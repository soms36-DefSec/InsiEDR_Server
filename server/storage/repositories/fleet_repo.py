"""
server/storage/repositories/fleet_repo.py
-----------------------------------------
Fleet Management & Agent Health Repository.
Operates primarily against PostgreSQL 16 for ACID state consistency.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from server.config import config

try:
    from psycopg2.extras import Json
except ImportError:
    class Json:  # type: ignore
        def __init__(self, adapted: Any) -> None:
            self.adapted = adapted

logger = logging.getLogger("insiedr.storage.fleet_repo")



def resolve_effective_agent_id(agent_id: str | None, hostname: str | None) -> str:
    """Resolve an agent identifier deterministically:
    - If None, empty, 'AUTO', or 'AGENT-DEFAULT', formats 'AGENT-{hostname}'.
    - If template 'AGENT-SANDY' is received on a host whose hostname is not 'SANDY',
      auto-corrects to 'AGENT-{hostname}' to match agent-side dynamic resolution.
    - Token substitutions: {hostname} and {computername}.
    - Preserves explicit custom IDs when valid.
    """
    clean_host = (hostname or "").strip(" \t\r\n\f\v")
    if not agent_id:
        return f"AGENT-{clean_host}" if clean_host else "AGENT-UNKNOWN"
    aid = agent_id.strip()
    if not aid or aid.upper() in ("AUTO", "AGENT-DEFAULT"):
        return f"AGENT-{clean_host}" if clean_host else aid
    if "{hostname}" in aid or "{computername}" in aid:
        return aid.replace("{hostname}", clean_host).replace("{computername}", clean_host)
    if aid.upper() == "AGENT-SANDY" and clean_host and clean_host.upper() != "SANDY":
        return f"AGENT-{clean_host}"
    return aid


def _is_sqlite_cursor(cur: Any) -> bool:
    """Detect SQLite cursors across both PostgresStorage adapters and test PG helpers."""
    raw_cursor = getattr(cur, "_cursor", getattr(cur, "cursor", cur))
    return type(raw_cursor).__module__.startswith("sqlite3") or hasattr(cur, "_is_sqlite")


def _has_table(cur: Any, table_name: str) -> bool:
    """Safe table existence check for both SQLite and PostgreSQL."""
    if _is_sqlite_cursor(cur):
        try:
            cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = %s", (table_name,))
            return bool(cur.fetchone())
        except Exception:
            return False
    try:
        cur.execute("SELECT to_regclass(%s)", (table_name,))
        row = cur.fetchone()
        return bool(row and row[0])
    except Exception:
        return False


def _has_column(cur: Any, table_name: str, column_name: str) -> bool:
    """Safe column existence check for both SQLite and PostgreSQL."""
    if _is_sqlite_cursor(cur):
        try:
            cur.execute(f"PRAGMA table_info({table_name})")
            cols = [row[1].lower() for row in cur.fetchall()]
            return column_name.lower() in cols
        except Exception:
            return False
    try:
        cur.execute(
            """
            SELECT 1 FROM information_schema.columns 
            WHERE table_name = %s AND column_name = %s
            """,
            (table_name, column_name),
        )
        return bool(cur.fetchone())
    except Exception:
        return False


class FleetRepository:
    """Encapsulates fleet discovery, agent lifecycle, and PC online/offline status."""

    def __init__(self, postgres_storage: Any, clickhouse_storage: Optional[Any] = None) -> None:
        self.pg = postgres_storage
        self.ch = clickhouse_storage
        self._hb_lock = threading.Lock()
        self._hb_last_history: Dict[str, float] = {}
        self._cred_cache: Dict[str, str] = {}

    def upsert_agent(self, decrypted_payload: Dict[str, Any]) -> None:
        """Register or update an agent's heartbeat and host hardware profile."""
        agent_id = decrypted_payload.get("agent_id")
        hostname = decrypted_payload.get("hostname")
        if hostname is not None:
            hostname = hostname.strip(" \t\r\n\f\v")
            if not hostname:
                hostname = None

        if not agent_id and not hostname:
            return

        username = decrypted_payload.get("username")
        os_info = decrypted_payload.get("os") or {}

        effective_agent_id = resolve_effective_agent_id(agent_id, hostname)

        # Parse collected_at if present to prevent historical/replayed telemetry from marking PC online
        collected_at_raw = decrypted_payload.get("collected_at")
        seen_dt = None
        if collected_at_raw and isinstance(collected_at_raw, str):
            try:
                dt = datetime.fromisoformat(collected_at_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                seen_dt = dt if dt <= now else now
            except Exception:
                seen_dt = None

        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    INSERT INTO agents (
                        agent_id, hostname, username_last_seen, os_system, os_release, 
                        os_version, os_machine, first_seen_at, last_seen_at, last_payload_id, status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, COALESCE(%s, CURRENT_TIMESTAMP), COALESCE(%s, CURRENT_TIMESTAMP), %s, %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), agents.hostname),
                        username_last_seen = COALESCE(EXCLUDED.username_last_seen, agents.username_last_seen),
                        os_system = COALESCE(EXCLUDED.os_system, agents.os_system),
                        os_release = COALESCE(EXCLUDED.os_release, agents.os_release),
                        os_version = COALESCE(EXCLUDED.os_version, agents.os_version),
                        os_machine = COALESCE(EXCLUDED.os_machine, agents.os_machine),
                        last_seen_at = CASE
                            WHEN EXCLUDED.last_seen_at IS NOT NULL
                            THEN GREATEST(agents.last_seen_at, EXCLUDED.last_seen_at)
                            ELSE agents.last_seen_at
                        END,
                        last_payload_id = EXCLUDED.last_payload_id,
                        status = EXCLUDED.status
                    """,
                    (
                        effective_agent_id,
                        hostname,
                        username,
                        os_info.get("system"),
                        os_info.get("release"),
                        os_info.get("version"),
                        os_info.get("machine"),
                        seen_dt,
                        seen_dt,
                        decrypted_payload.get("payload_id"),
                        "active",
                    ),
                )
                conn.commit()

    def list_agents(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """List registered fleet endpoints with dynamic active/offline status."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                has_extended = _has_column(cur, "agents", "username_last_seen")
                if has_extended:
                    cur.execute(
                        """
                        SELECT agent_id, hostname, username_last_seen, os_system, os_release, os_version, os_machine,
                               first_seen_at, last_seen_at, last_payload_id,
                               CASE WHEN last_seen_at > CURRENT_TIMESTAMP - INTERVAL '5 minutes' THEN 'active' ELSE 'offline' END as status
                        FROM agents
                        ORDER BY last_seen_at DESC
                        LIMIT %s OFFSET %s
                        """,
                        (limit, offset),
                    )
                else:
                    cur.execute(
                        """
                        SELECT agent_id, hostname, NULL as username_last_seen, NULL as os_system, NULL as os_release, NULL as os_version, NULL as os_machine,
                               NULL as first_seen_at, last_seen_at, NULL as last_payload_id,
                               CASE WHEN last_seen_at > CURRENT_TIMESTAMP - INTERVAL '5 minutes' THEN 'active' ELSE 'offline' END as status
                        FROM agents
                        ORDER BY last_seen_at DESC
                        LIMIT %s OFFSET %s
                        """,
                        (limit, offset),
                    )
                cols = [col[0] for col in cur.description or []]
                rows = cur.fetchall()
                results = []
                for row in rows:
                    item = dict(zip(cols, row))
                    if isinstance(item.get("first_seen_at"), datetime):
                        item["first_seen_at"] = item["first_seen_at"].isoformat()
                    if isinstance(item.get("last_seen_at"), datetime):
                        item["last_seen_at"] = item["last_seen_at"].isoformat()
                    results.append(item)
                return results

    def sync_discovered_agents(self, cur: Any = None, conn: Any = None) -> int:
        """Ensure real endpoints are present in agents table and clean up synthetic loadtest rows.

        Dynamically discovers distinct hostnames from:
          1. ClickHouse (if available): raw_payloads, collector_results, telemetry_events
          2. agent_heartbeats in PostgreSQL
          3. Existing rows in agents where hostname was missing or NULL
          4. raw_payloads & collector_results in PostgreSQL
        and backfills/upserts them into the agents table with consistent UTC last_seen_at.
        Historical telemetry records older than 5 minutes are classified strictly as 'offline'.
        """
        if cur is not None:
            return self._sync_discovered_agents_with_cursor(cur, conn)
        with self.pg.connection() as c_conn:
            with closing(c_conn.cursor()) as c_cur:
                return self._sync_discovered_agents_with_cursor(c_cur, c_conn)

    def _sync_discovered_agents_with_cursor(self, cur: Any, conn: Any = None) -> int:
        synced = 0
        whitespace = " \t\r\n\f\v"
        if not _has_table(cur, "agents"):
            return 0

        _is_sqlite = _is_sqlite_cursor(cur)

        # 1. Clean up any synthetic loadtest rows
        try:
            if not _is_sqlite:
                cur.execute("SAVEPOINT sp_del_lt")
            cur.execute(
                """
                DELETE FROM agents 
                WHERE LOWER(hostname) LIKE %s 
                   OR LOWER(agent_id) LIKE %s
                """,
                ("loadtest-%", "%loadtest-%"),
            )
            if not _is_sqlite:
                cur.execute("RELEASE SAVEPOINT sp_del_lt")
        except Exception as err:
            if not _is_sqlite:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_del_lt")
                except Exception:
                    pass
            logger.debug("Non-fatal: cleanup of loadtest agents failed: %s", err)

        # 2. Discover hostnames across all telemetry & inventory sources
        discovered_hosts: dict[str, dict[str, Any]] = {}

        # 2a. ClickHouse discovery (instant O(1) across 1.2M+ rows)
        if self.ch and hasattr(self.ch, "get_discovered_hosts"):
            try:
                ch_hosts = self.ch.get_discovered_hosts()
                for hl, host_info in ch_hosts.items():
                    discovered_hosts[hl] = dict(host_info)
            except Exception as ch_err:
                logger.debug("Non-fatal: ClickHouse fleet discovery failed: %s", ch_err)

        # 2b. agent_heartbeats
        if _has_table(cur, "agent_heartbeats"):
            try:
                if not _is_sqlite:
                    cur.execute("SAVEPOINT sp_hb")
                cur.execute(
                    """
                    SELECT BTRIM(hostname, %s) AS hname, MAX(received_at) AS last_seen, MAX(agent_id) AS aid
                    FROM agent_heartbeats
                    WHERE hostname IS NOT NULL AND BTRIM(hostname, %s) != ''
                      AND LOWER(BTRIM(hostname, %s)) NOT LIKE %s
                    GROUP BY BTRIM(hostname, %s)
                    """,
                    (whitespace, whitespace, whitespace, "loadtest-%", whitespace),
                )
                for row in cur.fetchall():
                    h = (row[0] or "").strip()
                    if h:
                        hl = h.lower()
                        seen = row[1]
                        aid = row[2] or f"AGENT-{h}"
                        if hl in discovered_hosts:
                            curr = discovered_hosts[hl]
                            if seen and (not curr["last_seen_at"] or str(seen) > str(curr["last_seen_at"])):
                                curr["last_seen_at"] = seen
                        else:
                            discovered_hosts[hl] = {
                                "hostname": h,
                                "last_seen_at": seen,
                                "agent_id": aid,
                                "username": None,
                            }
                if not _is_sqlite:
                    cur.execute("RELEASE SAVEPOINT sp_hb")
            except Exception as hb_err:
                if not _is_sqlite:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_hb")
                    except Exception:
                        pass
                logger.debug("Non-fatal: heartbeats scan failed: %s", hb_err)

        # 2c. Backfill agents with missing or empty hostname from agent_id
        try:
            if not _is_sqlite:
                cur.execute("SAVEPOINT sp_ag")
            uname_col = "username_last_seen" if _has_column(cur, "agents", "username_last_seen") else "NULL"
            cur.execute(
                f"""
                SELECT agent_id, last_seen_at, {uname_col}
                FROM agents
                WHERE (hostname IS NULL OR BTRIM(hostname, %s) = '')
                  AND agent_id IS NOT NULL
                  AND LOWER(agent_id) NOT IN ('auto', 'agent-default', 'agent-unknown')
                  AND LOWER(agent_id) NOT LIKE %s
                """,
                (whitespace, "%loadtest-%"),
            )
            for row in cur.fetchall():
                aid = (row[0] or "").strip()
                seen = row[1]
                uname = row[2]
                h = re.sub(r"^agent-", "", aid, flags=re.IGNORECASE).strip()
                if h and h.lower() not in ("auto", "agent-default", "agent-unknown"):
                    hl = h.lower()
                    if hl in discovered_hosts:
                        curr = discovered_hosts[hl]
                        if seen and (not curr["last_seen_at"] or str(seen) > str(curr["last_seen_at"])):
                            curr["last_seen_at"] = seen
                    else:
                        discovered_hosts[hl] = {
                            "hostname": h,
                            "last_seen_at": seen,
                            "agent_id": aid,
                            "username": uname,
                        }
            if not _is_sqlite:
                cur.execute("RELEASE SAVEPOINT sp_ag")
        except Exception as ag_err:
            if not _is_sqlite:
                try:
                    cur.execute("ROLLBACK TO SAVEPOINT sp_ag")
                except Exception:
                    pass
            logger.debug("Non-fatal: existing agents scan failed: %s", ag_err)

        # 2d. raw_payloads in PostgreSQL (only if ClickHouse discovery yielded 0 hosts)
        if len(discovered_hosts) == 0 and _has_table(cur, "raw_payloads"):
            try:
                if not _is_sqlite:
                    cur.execute("SAVEPOINT sp_rp")
                uname_select = "MAX(username)" if _has_column(cur, "raw_payloads", "username") else "NULL"
                cur.execute(
                    f"""
                    SELECT BTRIM(hostname, %s) AS hname,
                           MAX(COALESCE(payload_collected_at, received_at)) AS last_seen,
                           MAX(agent_id) AS aid,
                           {uname_select} AS uname
                    FROM raw_payloads
                    WHERE hostname IS NOT NULL AND BTRIM(hostname, %s) != ''
                      AND LOWER(BTRIM(hostname, %s)) NOT LIKE %s
                    GROUP BY BTRIM(hostname, %s)
                    """,
                    (whitespace, whitespace, whitespace, "loadtest-%", whitespace),
                )
                for row in cur.fetchall():
                    h = (row[0] or "").strip()
                    if h:
                        hl = h.lower()
                        seen = row[1]
                        aid = row[2] or f"AGENT-{h}"
                        uname = row[3]
                        if hl in discovered_hosts:
                            curr = discovered_hosts[hl]
                            if seen and (not curr["last_seen_at"] or str(seen) > str(curr["last_seen_at"])):
                                curr["last_seen_at"] = seen
                            if uname and not curr.get("username"):
                                curr["username"] = uname
                        else:
                            discovered_hosts[hl] = {
                                "hostname": h,
                                "last_seen_at": seen,
                                "agent_id": aid,
                                "username": uname,
                            }
                if not _is_sqlite:
                    cur.execute("RELEASE SAVEPOINT sp_rp")
            except Exception as rp_err:
                if not _is_sqlite:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_rp")
                    except Exception:
                        pass
                logger.debug("Non-fatal: raw_payloads scan failed: %s", rp_err)

        # 2e. collector_results in PostgreSQL (only if ClickHouse discovery yielded 0 hosts)
        if len(discovered_hosts) == 0 and _has_table(cur, "collector_results"):
            try:
                if not _is_sqlite:
                    cur.execute("SAVEPOINT sp_cr")
                cur.execute(
                    """
                    SELECT BTRIM(hostname, %s) AS hname,
                           MAX(collector_collected_at) AS last_seen,
                           MAX(agent_id) AS aid
                    FROM collector_results
                    WHERE hostname IS NOT NULL AND BTRIM(hostname, %s) != ''
                      AND LOWER(BTRIM(hostname, %s)) NOT LIKE %s
                    GROUP BY BTRIM(hostname, %s)
                    """,
                    (whitespace, whitespace, whitespace, "loadtest-%", whitespace),
                )
                for row in cur.fetchall():
                    h = (row[0] or "").strip()
                    if h:
                        hl = h.lower()
                        seen = row[1]
                        aid = row[2] or f"AGENT-{h}"
                        if hl in discovered_hosts:
                            curr = discovered_hosts[hl]
                            if seen and (not curr["last_seen_at"] or str(seen) > str(curr["last_seen_at"])):
                                curr["last_seen_at"] = seen
                        else:
                            discovered_hosts[hl] = {
                                "hostname": h,
                                "last_seen_at": seen,
                                "agent_id": aid,
                                "username": None,
                            }
                if not _is_sqlite:
                    cur.execute("RELEASE SAVEPOINT sp_cr")
            except Exception as cr_err:
                if not _is_sqlite:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_cr")
                    except Exception:
                        pass
                logger.debug("Non-fatal: collector_results scan failed: %s", cr_err)
        # 3. Upsert discovered hosts into agents
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=getattr(config, "agent_online_threshold_seconds", 300))
        for hl, host_data in discovered_hosts.items():
            hname = host_data["hostname"]
            aid = resolve_effective_agent_id(host_data.get("agent_id"), hname)
            seen = host_data.get("last_seen_at")
            user = host_data.get("username")

            seen_dt = None
            if seen is not None:
                if isinstance(seen, str):
                    try:
                        dt = datetime.fromisoformat(seen.replace("Z", "+00:00"))
                        seen_dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
                    except Exception:
                        seen_dt = None
                elif isinstance(seen, datetime):
                    seen_dt = seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc)
            if seen_dt and seen_dt > now:
                seen_dt = now

            status = "active" if (seen_dt and seen_dt > cutoff) else "offline"

            try:
                if not _is_sqlite:
                    cur.execute("SAVEPOINT sp_up")
                cur.execute(
                    """
                    INSERT INTO agents (
                        agent_id, hostname, username_last_seen, first_seen_at, last_seen_at, status
                    )
                    VALUES (%s, %s, %s, COALESCE(%s, CURRENT_TIMESTAMP), COALESCE(%s, CURRENT_TIMESTAMP), %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), agents.hostname),
                        username_last_seen = COALESCE(EXCLUDED.username_last_seen, agents.username_last_seen),
                        last_seen_at = CASE
                            WHEN EXCLUDED.last_seen_at IS NOT NULL
                            THEN GREATEST(agents.last_seen_at, EXCLUDED.last_seen_at)
                            ELSE agents.last_seen_at
                        END,
                        status = EXCLUDED.status
                    """,
                    (aid, hname, user, seen_dt, seen_dt, status),
                )
                if not _is_sqlite:
                    cur.execute("RELEASE SAVEPOINT sp_up")
                synced += 1
            except Exception as up_err:
                if not _is_sqlite:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_up")
                    except Exception:
                        pass
                try:
                    cur.execute(
                        "INSERT INTO agents (agent_id, hostname, last_seen_at) VALUES (%s, %s, %s)",
                        (aid, hname, seen_dt.isoformat() if seen_dt else None),
                    )
                    synced += 1
                except Exception:
                    pass

        if conn and hasattr(conn, "commit"):
            try:
                conn.commit()
            except Exception:
                pass
        return synced

    def get_pc_status(self, seconds_since_online: int = 300) -> Dict[str, Any]:
        """Return counts and their complete hostname breakdown from one snapshot.

        Multiple agent registrations for one hostname represent one PC; its
        newest observation determines presence. Blank names and synthetic
        loadtest prefixes never count.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=seconds_since_online)
        now = datetime.now(timezone.utc)
        whitespace = " \t\r\n\f\v"
        query_sql = """
            SELECT MAX(hname) AS hostname, MAX(last_seen_at) AS last_seen_at
            FROM (
                SELECT 
                    CASE
                        WHEN hostname IS NOT NULL AND BTRIM(hostname, %s) != '' THEN BTRIM(hostname, %s)
                        WHEN agent_id IS NOT NULL AND LOWER(agent_id) LIKE %s 
                             AND LOWER(SUBSTR(agent_id, 7)) NOT IN ('auto', 'agent-default', 'agent-unknown', 'default', 'unknown') 
                             AND BTRIM(SUBSTR(agent_id, 7), %s) != ''
                             THEN BTRIM(SUBSTR(agent_id, 7), %s)
                        ELSE NULL
                    END AS hname,
                    last_seen_at
                FROM agents
            ) AS named_agents
            WHERE hname IS NOT NULL 
              AND BTRIM(hname, %s) != ''
              AND LOWER(BTRIM(hname, %s)) NOT LIKE %s
            GROUP BY LOWER(hname)
            ORDER BY 1
        """
        query_params = (
            whitespace,
            whitespace,
            "agent-%",
            whitespace,
            whitespace,
            whitespace,
            whitespace,
            "loadtest-%",
        )

        raw_endpoints = []
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(query_sql, query_params)
                cols = [col[0] for col in cur.description or []]
                raw_endpoints = [dict(zip(cols, row)) for row in cur.fetchall()]

        # Discovery/backfill is maintenance work, never a dashboard read side effect.

        endpoints = []
        for ep in raw_endpoints:
            hname = ep["hostname"]
            raw_seen = ep.get("last_seen_at")
            seen_dt = None
            if raw_seen is not None:
                if isinstance(raw_seen, str):
                    try:
                        dt = datetime.fromisoformat(raw_seen.replace("Z", "+00:00"))
                        seen_dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
                    except Exception:
                        seen_dt = None
                elif isinstance(raw_seen, datetime):
                    seen_dt = raw_seen if raw_seen.tzinfo else raw_seen.replace(tzinfo=timezone.utc)

            # Clamp future timestamp to server current time
            if seen_dt and seen_dt > now:
                seen_dt = now

            if isinstance(raw_seen, datetime):
                iso_seen = seen_dt.isoformat() if seen_dt else None
            elif isinstance(raw_seen, str):
                iso_seen = seen_dt.isoformat() if (seen_dt and seen_dt >= now) else raw_seen
            else:
                iso_seen = None

            is_online = bool(seen_dt and seen_dt > cutoff)
            endpoints.append({
                "hostname": hname,
                "last_seen_at": iso_seen,
                "status": "online" if is_online else "offline",
            })

        endpoints.sort(key=lambda x: x["hostname"])
        online_pcs = sum(endpoint["status"] == "online" for endpoint in endpoints)
        return {
            "total_pcs": len(endpoints),
            "online_pcs": online_pcs,
            "offline_pcs": len(endpoints) - online_pcs,
            "endpoints": endpoints,
        }

    def upsert_agent_heartbeat(
        self,
        agent_id: str,
        hostname: str,
        ip_address: str | None = None,
        agent_version: str | None = None,
        status: str = "active",
        metrics: Dict[str, Any] | None = None,
        config_version: str | None = None,
    ) -> None:
        """Register or update an agent's heartbeat, status, and health metrics."""
        if not agent_id:
            return
        if hostname is not None:
            hostname = hostname.strip(" \t\r\n\f\v")
            if not hostname:
                hostname = None

        effective_agent_id = resolve_effective_agent_id(agent_id, hostname)
        metrics = metrics or {}
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    INSERT INTO agents (
                        agent_id, hostname, first_seen_at, last_seen_at, status
                    )
                    VALUES (%s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), agents.hostname),
                        last_seen_at = CURRENT_TIMESTAMP,
                        status = EXCLUDED.status
                    """,
                    (effective_agent_id, hostname, status),
                )
                # Coalesce immutable heartbeat history writes to protect HDD WAL bandwidth.
                interval = float(os.environ.get("INSIEDR_HEARTBEAT_HISTORY_INTERVAL_SECONDS", "60"))
                now_mono = time.monotonic()
                write_history = interval <= 0
                if not write_history:
                    with self._hb_lock:
                        last = self._hb_last_history.get(agent_id)
                        if last is None or (now_mono - last) >= interval:
                            self._hb_last_history[agent_id] = now_mono
                            if len(self._hb_last_history) > 10000:
                                self._hb_last_history.clear()
                            write_history = True
                if write_history:
                    try:
                        cur.execute(
                            """
                            INSERT INTO agent_heartbeats (
                                agent_id, hostname, ip_address, agent_version, status, metrics_json, config_version, received_at
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                            """,
                            (
                                agent_id,
                                hostname,
                                ip_address,
                                agent_version,
                                status,
                                Json(metrics),
                                config_version,
                            ),
                        )
                    except Exception as hb_err:
                        logger.debug("Non-fatal: could not log to agent_heartbeats: %s", hb_err)
                conn.commit()

    VALID_TASK_STATUSES = {
        "pending", "dispatched", "acknowledged", "running",
        "success", "completed", "failed", "rejected", "timeout", "cancelled"
    }
    TERMINAL_STATES = {
        "success", "completed", "failed", "rejected", "timeout", "cancelled"
    }

    def queue_task(
        self,
        agent_id: str,
        command: str,
        params: Dict[str, Any] | None = None,
        signature: str | None = None,
        task_id: str | None = None,
        actor_id: str | None = None,
        actor_role: str | None = None,
        ip_address: str | None = None,
    ) -> str:
        """Enqueue a remote containment/investigation command for the agent."""
        if not task_id:
            import uuid
            task_id = str(uuid.uuid4())
        params = params or {}
        actor = actor_id or "system"
        role = actor_role or "operator"
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                self._insert_task_and_audit_cursor(
                    cur=cur,
                    agent_id=agent_id,
                    command=command,
                    params=params,
                    signature=signature,
                    task_id=task_id,
                    actor=actor,
                    role=role,
                    ip_address=ip_address,
                    ensure_agent_exists=True,
                )
                conn.commit()
        return task_id

    @staticmethod
    def _ensure_case_audit_table_cursor(cur: Any) -> None:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS case_evidence_audit (
                audit_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                operator_id TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                target_path TEXT,
                task_id TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def _insert_task_and_audit_cursor(
        *,
        cur: Any,
        agent_id: str,
        command: str,
        params: Dict[str, Any],
        signature: str | None,
        task_id: str,
        actor: str,
        role: str,
        ip_address: str | None,
        ensure_agent_exists: bool,
    ) -> None:
        if ensure_agent_exists:
            cur.execute(
                """
                INSERT INTO agents (agent_id, status, first_seen_at, last_seen_at)
                VALUES (%s, 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT (agent_id) DO NOTHING
                """,
                (agent_id,),
            )
        cur.execute(
            """
            INSERT INTO agent_tasks (
                task_id, agent_id, command, params_json, signature, status, created_at
            )
            VALUES (%s, %s, %s, %s, %s, 'pending', CURRENT_TIMESTAMP)
            """,
            (task_id, agent_id, command, Json(params), signature),
        )
        try:
            cur.execute(
                """
                INSERT INTO command_audit_log (
                    task_id, agent_id, command, params_json, actor_id, actor_role, ip_address, status, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'queued', CURRENT_TIMESTAMP)
                """,
                (task_id, agent_id, command, Json(params), actor, role, ip_address),
            )
        except Exception as audit_err:
            err_msg = str(audit_err).lower()
            if "command_audit_log" in err_msg and ("does not exist" in err_msg or "no such table" in err_msg):
                pass
            else:
                raise

    def create_case_evidence_request(
        self,
        *,
        audit_id: str,
        task_id: str,
        tenant_id: str,
        endpoint_id: str,
        case_id: str,
        operator_id: str,
        actor_role: str,
        evidence_type: str,
        target_path: str | None,
        params: Dict[str, Any],
        signature: str | None,
        requested_at: str,
        expires_at: str,
        ip_address: str | None = None,
    ) -> None:
        """Atomically persist dispatch task, command audit log, and case_evidence_audit in ONE transaction."""
        with self.pg.connection() as conn:
            try:
                with closing(conn.cursor()) as cur:
                    self._ensure_case_audit_table_cursor(cur)
                    cur.execute("SELECT agent_id FROM agents WHERE agent_id = %s", (endpoint_id,))
                    if cur.fetchone() is None:
                        raise LookupError(f"Endpoint '{endpoint_id}' not found")
                    self._insert_task_and_audit_cursor(
                        cur=cur,
                        agent_id=endpoint_id,
                        command="retrieve_case_evidence",
                        params=params,
                        signature=signature,
                        task_id=task_id,
                        actor=operator_id,
                        role=actor_role,
                        ip_address=ip_address,
                        ensure_agent_exists=False,
                    )
                    cur.execute(
                        """
                        INSERT INTO case_evidence_audit (
                            audit_id, tenant_id, endpoint_id, case_id, operator_id,
                            evidence_type, target_path, task_id, requested_at, expires_at, status
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            audit_id,
                            tenant_id,
                            endpoint_id,
                            case_id,
                            operator_id,
                            evidence_type,
                            target_path,
                            task_id,
                            requested_at,
                            expires_at,
                            "queued",
                        ),
                    )
                conn.commit()
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise

    def get_pending_tasks(self, agent_id: str) -> List[Dict[str, Any]]:
        """Fetch pending tasks or expired unacknowledged leases for the given agent."""
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                try:
                    cur.execute(
                        """
                        SELECT task_id, command, params_json, signature
                        FROM agent_tasks
                        WHERE agent_id = %s
                          AND (
                            status = 'pending'
                            OR (status = 'dispatched' AND acknowledged_at IS NULL AND lease_expires_at IS NOT NULL AND lease_expires_at < %s)
                          )
                        ORDER BY created_at ASC
                        """,
                        (agent_id, now),
                    )
                except Exception:
                    # Fallback if lease columns are not present in legacy schema
                    cur.execute(
                        """
                        SELECT task_id, command, params_json, signature
                        FROM agent_tasks
                        WHERE agent_id = %s AND status = 'pending'
                        ORDER BY created_at ASC
                        """,
                        (agent_id,),
                    )
                cols = [col[0] for col in cur.description or []]
                rows = cur.fetchall()
                tasks = []
                for row in rows:
                    item = dict(zip(cols, row))
                    if isinstance(item.get("params_json"), str):
                        try:
                            item["params"] = json.loads(item["params_json"])
                        except Exception:
                            item["params"] = {}
                    else:
                        item["params"] = item.get("params_json") or {}
                    tasks.append({
                        "task_id": item["task_id"],
                        "command": item["command"],
                        "params": item["params"],
                        "signature": item.get("signature"),
                    })
                return tasks

    def mark_tasks_dispatched(self, task_ids: List[str], lease_seconds: int = 120) -> None:
        """Mark tasks as dispatched to the agent with a recoverable delivery lease."""
        if not task_ids:
            return
        from datetime import datetime, timezone, timedelta
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                for tid in task_ids:
                    try:
                        cur.execute(
                            """
                            UPDATE agent_tasks
                            SET status = 'dispatched',
                                dispatched_at = CURRENT_TIMESTAMP,
                                dispatch_count = COALESCE(dispatch_count, 0) + 1,
                                lease_expires_at = %s
                            WHERE task_id = %s AND (status = 'pending' OR (status = 'dispatched' AND acknowledged_at IS NULL))
                            """,
                            (expires_at, tid),
                        )
                    except Exception:
                        # Fallback for schema without lease columns
                        cur.execute(
                            """
                            UPDATE agent_tasks
                            SET status = 'dispatched', dispatched_at = CURRENT_TIMESTAMP
                            WHERE task_id = %s AND status = 'pending'
                            """,
                            (tid,),
                        )
                conn.commit()

    def acknowledge_task(self, agent_id: str, task_id: str) -> bool:
        """Explicitly acknowledge receipt of a task by the executing agent."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                try:
                    cur.execute(
                        """
                        UPDATE agent_tasks
                        SET status = 'acknowledged', acknowledged_at = CURRENT_TIMESTAMP
                        WHERE task_id = %s AND agent_id = %s AND status IN ('pending', 'dispatched')
                        """,
                        (task_id, agent_id),
                    )
                except Exception:
                    cur.execute(
                        """
                        UPDATE agent_tasks
                        SET status = 'acknowledged'
                        WHERE task_id = %s AND agent_id = %s AND status IN ('pending', 'dispatched')
                        """,
                        (task_id, agent_id),
                    )
                conn.commit()
                return cur.rowcount > 0

    def update_task_result(
        self,
        agent_id: str,
        task_id: str,
        status: str,
        exit_code: int,
        message: str,
        completed_at: str | None = None,
    ) -> bool:
        """Update task execution result reported by agent.
        Enforces:
        1. Task ownership in SQL by BOTH task_id AND agent_id.
        2. Legal state transitions (terminal states cannot be overwritten with different states).
        3. Allowed status validation.
        """
        normalized_status = status.lower().strip()
        if normalized_status not in self.VALID_TASK_STATUSES:
            logger.warning("Rejected invalid task status '%s' for task %s", status, task_id)
            return False

        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    UPDATE agent_tasks
                    SET status = %s, exit_code = %s, message = %s, completed_at = CURRENT_TIMESTAMP
                    WHERE task_id = %s AND agent_id = %s
                      AND (status NOT IN ('success', 'completed', 'failed', 'rejected', 'timeout', 'cancelled') OR status = %s)
                    """,
                    (normalized_status, exit_code, message, task_id, agent_id, normalized_status),
                )
                updated = cur.rowcount > 0
                if updated:
                    try:
                        cur.execute(
                            """
                            UPDATE command_audit_log
                            SET status = %s
                            WHERE task_id = %s AND agent_id = %s
                            """,
                            (normalized_status, task_id, agent_id),
                        )
                    except Exception:
                        pass
                conn.commit()
                return updated

    def list_agent_tasks(self, agent_id: str, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """List historical tasks executed or queued for the agent."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    """
                    SELECT task_id, agent_id, command, params_json, signature, status, exit_code, message,
                           created_at, dispatched_at, completed_at
                    FROM agent_tasks
                    WHERE agent_id = %s
                    ORDER BY created_at DESC
                    LIMIT %s OFFSET %s
                    """,
                    (agent_id, limit, offset),
                )
                cols = [col[0] for col in cur.description or []]
                rows = cur.fetchall()
                results = []
                for row in rows:
                    item = dict(zip(cols, row))
                    if isinstance(item.get("params_json"), str):
                        try:
                            item["params"] = json.loads(item["params_json"])
                        except Exception:
                            item["params"] = {}
                    else:
                        item["params"] = item.get("params_json") or {}
                    results.append(item)
                return results

    def get_agent(self, agent_id: str) -> Dict[str, Any] | None:
        """Get agent details by ID across both PostgreSQL and lightweight SQLite test schemas."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                has_os_system = _has_column(cur, "agents", "os_system")
                has_tenant = _has_column(cur, "agents", "tenant_id")
                is_sqlite = _is_sqlite_cursor(cur)
                if has_os_system and not is_sqlite:
                    tenant_col = ", tenant_id" if has_tenant else ""
                    cur.execute(
                        f"""
                        SELECT agent_id{tenant_col}, hostname, username_last_seen, os_system, os_release, os_version, os_machine,
                               first_seen_at, last_seen_at, last_payload_id,
                               CASE WHEN last_seen_at > CURRENT_TIMESTAMP - INTERVAL '5 minutes' THEN 'active' ELSE 'offline' END as status
                        FROM agents
                        WHERE agent_id = %s
                        """,
                        (agent_id,),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM agents WHERE agent_id = %s",
                        (agent_id,),
                    )
                cols = [col[0] for col in cur.description or []]
                row = cur.fetchone()
                if row:
                    item = dict(zip(cols, row))
                    if isinstance(item.get("first_seen_at"), datetime):
                        item["first_seen_at"] = item["first_seen_at"].isoformat()
                    if isinstance(item.get("last_seen_at"), datetime):
                        item["last_seen_at"] = item["last_seen_at"].isoformat()
                    return item
                return None

    # F5: outcomes of register_agent_credential().
    CREDENTIAL_ISSUED = "issued"
    CREDENTIAL_ROTATED = "rotated"
    CREDENTIAL_EXISTS = "exists"
    CREDENTIAL_REVOKED = "revoked"
    CREDENTIAL_UNAUTHORIZED = "unauthorized"

    def register_agent_credential(
        self,
        agent_id: str,
        token_hash: str,
        *,
        hostname: str | None = None,
        agent_epoch: str | None = None,
        policy_group: str = "default",
        grace_hours: int = 24,
        current_token_hash: str | None = None,
        allow_enroll: bool = True,
        audit: dict[str, Any] | None = None,
    ) -> str:
        """Enroll a new agent credential or rotate an existing one (F5).

        * No credential yet: insert it when ``allow_enroll`` (the caller holds the enrollment token or is an
          authenticated agent), otherwise return ``"unauthorized"``.
        * Revoked credential: ``"revoked"``. Nothing here ever clears ``revoked``; un-revoking is an explicit
          operator action.
        * Existing credential: rotate only when ``current_token_hash`` is that agent's current token. The old token
          stays valid for ``grace_hours`` so batches already in flight still authenticate. Otherwise ``"exists"``.

        Writes are conditional (``ON CONFLICT DO NOTHING`` / ``WHERE token_hash = current``), so two concurrent
        registrations cannot both win. When a credential is written and ``audit`` is given, the audit row is
        committed in the same transaction. The schema comes from migrations 018 and 025 only (F20).
        """
        grace_expiry = datetime.now(timezone.utc) + timedelta(hours=max(1, grace_hours))
        outcome = self.CREDENTIAL_EXISTS
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                cur.execute(
                    "SELECT token_hash, revoked FROM agent_credentials WHERE agent_id = %s",
                    (agent_id,),
                )
                row = cur.fetchone()
                if row is None:
                    if not allow_enroll:
                        return self.CREDENTIAL_UNAUTHORIZED
                    cur.execute(
                        """
                        INSERT INTO agent_credentials (
                            agent_id, token_hash, previous_token_hash, previous_token_expires_at,
                            hostname, agent_epoch, policy_group, revoked, enrolled_at, rotated_at
                        )
                        VALUES (%s, %s, NULL, NULL, %s, %s, %s, FALSE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                        ON CONFLICT (agent_id) DO NOTHING
                        """,
                        (agent_id, token_hash, hostname, agent_epoch, policy_group),
                    )
                    if cur.rowcount == 1:
                        outcome = self.CREDENTIAL_ISSUED
                elif bool(row[1]):
                    return self.CREDENTIAL_REVOKED
                elif current_token_hash and hmac.compare_digest(str(row[0]), current_token_hash):
                    cur.execute(
                        """
                        UPDATE agent_credentials SET
                            previous_token_hash = token_hash,
                            previous_token_expires_at = %s,
                            token_hash = %s,
                            hostname = COALESCE(NULLIF(%s, ''), hostname),
                            agent_epoch = COALESCE(%s, agent_epoch),
                            rotated_at = CURRENT_TIMESTAMP
                        WHERE agent_id = %s AND token_hash = %s AND revoked = FALSE
                        """,
                        (grace_expiry.isoformat(), token_hash, hostname, agent_epoch, agent_id, current_token_hash),
                    )
                    if cur.rowcount == 1:
                        outcome = self.CREDENTIAL_ROTATED
                if outcome not in (self.CREDENTIAL_ISSUED, self.CREDENTIAL_ROTATED):
                    return outcome  # nothing written; the connection context rolls back on exit
                cur.execute(
                    """
                    INSERT INTO agents (agent_id, hostname, first_seen_at, last_seen_at, status)
                    VALUES (%s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'active')
                    ON CONFLICT (agent_id) DO UPDATE SET
                        hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), agents.hostname),
                        last_seen_at = CURRENT_TIMESTAMP,
                        status = 'active'
                    """,
                    (agent_id, hostname),
                )
                if audit is not None:
                    if outcome == self.CREDENTIAL_ROTATED:
                        # Only the holder of this agent's current token can rotate it, so that is the actor.
                        audit = {**audit, "actor_id": f"agent:{agent_id}", "actor_role": "agent"}
                    self._insert_credential_audit(cur, agent_id=agent_id, status=outcome, **audit)
                conn.commit()
        with self._hb_lock:
            self._cred_cache = {k: v for k, v in self._cred_cache.items() if v != agent_id}
            if len(self._cred_cache) >= 10000:
                self._cred_cache.clear()
            self._cred_cache[token_hash] = agent_id
        return outcome

    @staticmethod
    def _insert_credential_audit(
        cur: Any,
        *,
        agent_id: str,
        status: str,
        actor_id: str,
        actor_role: str,
        ip_address: str | None,
        params: dict[str, Any] | None = None,
    ) -> None:
        params_value: Any = json.dumps(params or {}) if _is_sqlite_cursor(cur) else Json(params or {})
        cur.execute(
            """
            INSERT INTO command_audit_log (
                task_id, agent_id, command, params_json, actor_id, actor_role, ip_address, status, created_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
            """,
            (
                f"cred-{uuid.uuid4().hex}",
                agent_id,
                "agent.credential.register",
                params_value,
                actor_id,
                actor_role,
                ip_address,
                status,
            ),
        )

    def record_agent_credential_audit(
        self,
        *,
        agent_id: str,
        status: str,
        actor_id: str,
        actor_role: str,
        ip_address: str | None,
        params: dict[str, Any] | None = None,
    ) -> None:
        """Audit a refused registration (F5). Issuances are audited inside register_agent_credential()."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                self._insert_credential_audit(
                    cur,
                    agent_id=agent_id,
                    status=status,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    ip_address=ip_address,
                    params=params,
                )
                conn.commit()

    def agent_credentials_schema_ready(self) -> bool:
        """True when migrations 018 and 025 created agent_credentials with its rotation columns (F20)."""
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                return _has_table(cur, "agent_credentials") and all(
                    _has_column(cur, "agent_credentials", col)
                    for col in ("previous_token_hash", "previous_token_expires_at", "revoked")
                )

    def resolve_agent_credential(self, token_hash: str) -> str | None:
        """Resolve an active or in-grace rotated per-agent credential hash to its bound agent_id."""
        with self._hb_lock:
            cached = self._cred_cache.get(token_hash)
            if cached is not None:
                return cached
        now_iso = datetime.now(timezone.utc).isoformat()
        with self.pg.connection() as conn:
            with closing(conn.cursor()) as cur:
                if not _has_table(cur, "agent_credentials"):
                    return None
                has_prev = _has_column(cur, "agent_credentials", "previous_token_hash")
                is_sqlite = _is_sqlite_cursor(cur)
                if has_prev:
                    if is_sqlite:
                        cur.execute(
                            """
                            SELECT agent_id, (token_hash = ?) AS is_primary
                            FROM agent_credentials
                            WHERE revoked = 0
                              AND (token_hash = ? OR (previous_token_hash = ? AND previous_token_expires_at > ?))
                            """,
                            (token_hash, token_hash, token_hash, now_iso),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT agent_id, (token_hash = %s) AS is_primary
                            FROM agent_credentials
                            WHERE revoked = FALSE
                              AND (token_hash = %s OR (previous_token_hash = %s AND previous_token_expires_at > %s))
                            """,
                            (token_hash, token_hash, token_hash, now_iso),
                        )
                    row = cur.fetchone()
                    agent_id = row[0] if row else None
                    is_primary = bool(row[1]) if row else False
                else:
                    if is_sqlite:
                        cur.execute(
                            "SELECT agent_id FROM agent_credentials WHERE token_hash = ? AND revoked = 0",
                            (token_hash,),
                        )
                    else:
                        cur.execute(
                            "SELECT agent_id FROM agent_credentials WHERE token_hash = %s AND revoked = FALSE",
                            (token_hash,),
                        )
                    row = cur.fetchone()
                    agent_id = row[0] if row else None
                    is_primary = bool(agent_id)
        if agent_id and is_primary:
            with self._hb_lock:
                if len(self._cred_cache) >= 10000:
                    self._cred_cache.clear()
                self._cred_cache[token_hash] = agent_id
        return agent_id

