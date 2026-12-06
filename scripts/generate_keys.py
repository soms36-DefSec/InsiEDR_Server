#!/usr/bin/env python3
"""
scripts/generate_keys.py
------------------------
Cross-repo cryptographic key generation, rotation, and validation CLI for InsiEDR.

Manages server `.env` secrets (`INSIEDR_AES_KEY`, `INSIEDR_PREVIOUS_AES_KEYS`, and
optional `--full-stack` database/cache/API credentials) alongside the Windows agent
`site.key` file without ever printing plaintext secrets to stdout or stderr.

Usage:
    python scripts/generate_keys.py --generate --write-env .env --write-site-key site.key
    python scripts/generate_keys.py --generate --full-stack --write-env .env.new --write-site-key site.key --template .env.example
    python scripts/generate_keys.py --rotate-from .env --grace-hours 48 --write-env .env.new --write-site-key site.key
    python scripts/generate_keys.py --validate --env .env --site-key site.key --strict-prod
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

repo_root = Path(__file__).resolve().parent.parent
if str(repo_root) not in sys.path:
    sys.path.insert(0, str(repo_root))

from shared.crypto_utils import (
    CryptoConfigError,
    key_fingerprint,
    normalize_aes_key,
    parse_tz_aware_utc_timestamp,
)

UTF8_BOM = b"\xef\xbb\xbf"
UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
UNSAFE_URL_CHARS = set("$@:/?#%")
FORBIDDEN_OUTPUT_NAMES = {".env.example", "agent_config.json.example"}
ENV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
ENV_COMMENT_RE = re.compile(r"^\s*#\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")

PLACEHOLDER_EXACT = {
    "op-live-sec-key-998244353",
    "ag-live-bearer-token-421778901",
    "dev-secret-key-do-not-use-in-production",
    "shared_fleet_token",
}


class KeyToolError(ValueError):
    """Raised when key generation, rotation, or validation fails."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _text_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _is_placeholder(val: str | None) -> bool:
    if not val:
        return True
    cleaned = val.strip().lower()
    if not cleaned:
        return True
    return (
        cleaned.startswith("replace_with_")
        or cleaned.startswith("your_")
        or "placeholder" in cleaned
        or "change-me" in cleaned
        or "change_me" in cleaned
        or "example" in cleaned
        or cleaned in PLACEHOLDER_EXACT
    )


def _validate_output_path(target: Path) -> Path:
    resolved = target.expanduser().resolve()
    if resolved.name in FORBIDDEN_OUTPUT_NAMES:
        raise KeyToolError(f"Refusing to write secret material to protected template file: {resolved.name}")
    if ".git" in resolved.parts:
        raise KeyToolError(f"Refusing to write secret material inside .git directory: {resolved}")
    return resolved


def _write_secure_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _backup_existing_env(env_path: Path, now_utc: datetime) -> Path:
    stamp = now_utc.strftime("%Y%m%dT%H%M%SZ")
    backup_path = env_path.with_name(f"{env_path.name}.bak.{stamp}")
    counter = 1
    while backup_path.exists():
        backup_path = env_path.with_name(f"{env_path.name}.bak.{stamp}.{counter}")
        counter += 1
    _write_secure_bytes(backup_path, env_path.read_bytes())
    return backup_path


def _strip_outer_quotes(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def _format_env_value(value: str) -> str:
    if any(ch in value for ch in (" ", "\t", "#", '"', "{", "}", "'")):
        if "'" not in value:
            return f"'{value}'"
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _parse_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise KeyToolError(f"Environment file does not exist: {path}")
    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(UTF8_BOM) or raw_bytes.startswith(UTF16_BOMS):
        raise KeyToolError(f"Environment file contains a byte-order mark (BOM): {path}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeyToolError(f"Environment file is not valid UTF-8: {path}") from exc

    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = ENV_LINE_RE.match(stripped)
        if not match:
            continue
        key = match.group(1).strip()
        val = _strip_outer_quotes(match.group(2))
        values[key] = val
    return values


def _replace_url_password(url: str, new_password: str) -> str:
    stripped = url.strip()
    if "://" not in stripped and "password=" in stripped:
        return re.sub(
            r"(password\s*=\s*)(\S+)",
            rf"\1{new_password}",
            stripped,
            count=1,
            flags=re.IGNORECASE,
        )
    parsed = urlsplit(stripped)
    if not parsed.netloc or "@" not in parsed.netloc:
        return stripped
    userinfo, host_port = parsed.netloc.rsplit("@", 1)
    if ":" in userinfo:
        user, _old_pw = userinfo.split(":", 1)
        new_userinfo = f"{user}:{new_password}"
    else:
        new_userinfo = f"{userinfo}:{new_password}"
    return urlunsplit((parsed.scheme, f"{new_userinfo}@{host_port}", parsed.path, parsed.query, parsed.fragment))


def _render_env_text(base_lines: list[str], updates: dict[str, str]) -> str:
    pending = dict(updates)
    out_lines: list[str] = []
    active_keys: set[str] = set()

    for line in base_lines:
        match = ENV_LINE_RE.match(line)
        if match:
            key = match.group(1)
            active_keys.add(key)
            if key in pending:
                val = pending.pop(key)
                out_lines.append(f"{key}={_format_env_value(val)}")
                continue
        out_lines.append(line)

    # Uncomment commented template lines for remaining keys not already active.
    if pending:
        updated_lines: list[str] = []
        for line in out_lines:
            cmatch = ENV_COMMENT_RE.match(line)
            if cmatch:
                key = cmatch.group(1)
                if key in pending and key not in active_keys:
                    val = pending.pop(key)
                    active_keys.add(key)
                    updated_lines.append(f"{key}={_format_env_value(val)}")
                    continue
            updated_lines.append(line)
        out_lines = updated_lines

    for key, val in pending.items():
        out_lines.append(f"{key}={_format_env_value(val)}")

    rendered = "\n".join(out_lines)
    if rendered and not rendered.endswith("\n"):
        rendered += "\n"
    return rendered


def _resolve_template_lines(
    *,
    write_env: Path | None,
    template_path: Path | None,
    fallback_env: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    if template_path is not None:
        tpl = template_path.expanduser().resolve()
        if not tpl.is_file():
            raise KeyToolError(f"Template file does not exist: {tpl}")
        existing_map = _parse_env_file(tpl)
        return tpl.read_text(encoding="utf-8").splitlines(), existing_map

    if fallback_env is not None and fallback_env.is_file():
        existing_map = _parse_env_file(fallback_env)
        return fallback_env.read_text(encoding="utf-8").splitlines(), existing_map

    if write_env is not None and write_env.is_file():
        existing_map = _parse_env_file(write_env)
        return write_env.read_text(encoding="utf-8").splitlines(), existing_map

    for candidate in (Path.cwd() / ".env.example", repo_root / ".env.example"):
        if candidate.is_file():
            existing_map = _parse_env_file(candidate)
            return candidate.read_text(encoding="utf-8").splitlines(), existing_map

    return [], {}


def _parse_previous_aes_keys(raw: str) -> dict[str, dict[str, str]]:
    cleaned = raw.strip()
    if not cleaned:
        return {}

    if cleaned.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(cleaned)
        except Exception as exc:
            raise KeyToolError(f"INSIEDR_PREVIOUS_AES_KEYS contains malformed JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise KeyToolError("INSIEDR_PREVIOUS_AES_KEYS JSON must be an object mapping key_id to {key, expires_at}")
        out: dict[str, dict[str, str]] = {}
        for kid, spec in parsed.items():
            kid_str = str(kid or "").strip()
            if not kid_str:
                raise KeyToolError("INSIEDR_PREVIOUS_AES_KEYS contains an empty key_id")
            if not isinstance(spec, dict):
                raise KeyToolError(
                    f"Undated historical AES key '{kid_str}' in INSIEDR_PREVIOUS_AES_KEYS: "
                    "must be an object with 'key' and timezone-aware 'expires_at'"
                )
            mat = spec.get("key") if spec.get("key") is not None else spec.get("material")
            mat_str = str(mat or "").strip()
            if not mat_str:
                raise KeyToolError(f"Historical AES key '{kid_str}' in INSIEDR_PREVIOUS_AES_KEYS has empty key material")
            try:
                normalize_aes_key(mat_str)
                exp_dt = parse_tz_aware_utc_timestamp(
                    spec.get("expires_at"),
                    field_name=f"INSIEDR_PREVIOUS_AES_KEYS[{kid_str}].expires_at",
                )
            except CryptoConfigError as exc:
                raise KeyToolError(str(exc)) from exc
            out[kid_str] = {
                "key": mat_str,
                "expires_at": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        return out

    out = {}
    for item in cleaned.split(","):
        entry_raw = item.strip()
        if not entry_raw:
            continue
        if ":" not in entry_raw:
            raise KeyToolError(f"Invalid entry in INSIEDR_PREVIOUS_AES_KEYS (expected 'kid:<key>@<iso_utc>')")
        kid, mat_spec = entry_raw.split(":", 1)
        kid_str = kid.strip()
        mat_spec = mat_spec.strip()
        if not kid_str:
            raise KeyToolError("INSIEDR_PREVIOUS_AES_KEYS contains an empty key_id")
        if "@" not in mat_spec:
            raise KeyToolError(f"Undated historical AES key '{kid_str}' in INSIEDR_PREVIOUS_AES_KEYS (missing '@<expires_at>')")
        mat_str, exp_raw = mat_spec.rsplit("@", 1)
        mat_str = mat_str.strip()
        if not mat_str:
            raise KeyToolError(f"Historical AES key '{kid_str}' in INSIEDR_PREVIOUS_AES_KEYS has empty key material")
        try:
            normalize_aes_key(mat_str)
            exp_dt = parse_tz_aware_utc_timestamp(
                exp_raw.strip(),
                field_name=f"INSIEDR_PREVIOUS_AES_KEYS[{kid_str}].expires_at",
            )
        except CryptoConfigError as exc:
            raise KeyToolError(str(exc)) from exc
        out[kid_str] = {
            "key": mat_str,
            "expires_at": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    return out


def _serialize_previous_aes_keys(entries: dict[str, dict[str, str]], fmt: str) -> str:
    if fmt == "comma":
        return ",".join(f"{kid}:{spec['key']}@{spec['expires_at']}" for kid, spec in entries.items())
    return json.dumps(entries, separators=(",", ":"))


def _resolve_aes_raw_from_env_map(env_map: dict[str, str]) -> bytes:
    aes_val = (env_map.get("INSIEDR_AES_KEY") or env_map.get("AES_KEY") or "").strip()
    if aes_val:
        if _is_placeholder(aes_val):
            raise KeyToolError("INSIEDR_AES_KEY is set to a placeholder value")
        try:
            return normalize_aes_key(aes_val)
        except CryptoConfigError as exc:
            raise KeyToolError(f"Invalid INSIEDR_AES_KEY: {exc}") from exc

    aes_path_str = (env_map.get("INSIEDR_AES_KEY_PATH") or env_map.get("AES_KEY_PATH") or "").strip()
    if aes_path_str:
        aes_path = Path(aes_path_str).expanduser()
        if not aes_path.is_file():
            raise KeyToolError(f"INSIEDR_AES_KEY_PATH file does not exist: {aes_path}")
        try:
            return normalize_aes_key(aes_path.read_bytes().strip())
        except CryptoConfigError as exc:
            raise KeyToolError(f"Invalid key in INSIEDR_AES_KEY_PATH: {exc}") from exc

    raise KeyToolError("INSIEDR_AES_KEY (or INSIEDR_AES_KEY_PATH) is not set")


def _generate_full_stack_updates(
    existing_map: dict[str, str],
    *,
    include_kafka: bool,
) -> tuple[dict[str, str], list[tuple[str, str, str]]]:
    updates: dict[str, str] = {}
    diagnostics: list[tuple[str, str, str]] = []

    pg_pw = secrets.token_hex(32)
    ch_pw = secrets.token_hex(32)
    redis_pw = secrets.token_hex(32)
    secret_key = secrets.token_hex(32)
    operator_key = secrets.token_hex(32)
    enroll_token = secrets.token_hex(32)

    updates["POSTGRES_PASSWORD"] = pg_pw
    diagnostics.append(("POSTGRES_PASSWORD", "64-char hex", _text_fingerprint(pg_pw)))
    if "INSIEDR_DATABASE_DSN" in existing_map:
        updated_dsn = _replace_url_password(existing_map["INSIEDR_DATABASE_DSN"], pg_pw)
        updates["INSIEDR_DATABASE_DSN"] = updated_dsn
        diagnostics.append(("INSIEDR_DATABASE_DSN", "updated password", _text_fingerprint(pg_pw)))

    updates["CLICKHOUSE_PASSWORD"] = ch_pw
    diagnostics.append(("CLICKHOUSE_PASSWORD", "64-char hex", _text_fingerprint(ch_pw)))
    if "INSIEDR_CLICKHOUSE_PASSWORD" in existing_map:
        updates["INSIEDR_CLICKHOUSE_PASSWORD"] = ch_pw
        diagnostics.append(("INSIEDR_CLICKHOUSE_PASSWORD", "64-char hex", _text_fingerprint(ch_pw)))

    updates["REDIS_PASSWORD"] = redis_pw
    diagnostics.append(("REDIS_PASSWORD", "64-char hex", _text_fingerprint(redis_pw)))
    if "INSIEDR_REDIS_URL" in existing_map:
        updated_redis = _replace_url_password(existing_map["INSIEDR_REDIS_URL"], redis_pw)
        updates["INSIEDR_REDIS_URL"] = updated_redis
        if updated_redis != existing_map["INSIEDR_REDIS_URL"]:
            diagnostics.append(("INSIEDR_REDIS_URL", "updated password", _text_fingerprint(redis_pw)))

    updates["INSIEDR_SECRET_KEY"] = secret_key
    diagnostics.append(("INSIEDR_SECRET_KEY", "64-char hex", _text_fingerprint(secret_key)))

    updates["INSIEDR_OPERATOR_API_KEY"] = operator_key
    diagnostics.append(("INSIEDR_OPERATOR_API_KEY", "64-char hex", _text_fingerprint(operator_key)))

    updates["INSIEDR_ENROLLMENT_TOKEN"] = enroll_token
    diagnostics.append(("INSIEDR_ENROLLMENT_TOKEN", "64-char hex", _text_fingerprint(enroll_token)))

    if include_kafka:
        kafka_raw = secrets.token_bytes(32)
        kafka_b64 = base64.b64encode(kafka_raw).decode("ascii")
        updates["INSIEDR_KAFKA_RECORD_KEY"] = kafka_b64
        diagnostics.append(("INSIEDR_KAFKA_RECORD_KEY", "44-char base64 (32 bytes)", key_fingerprint(kafka_raw)))

    return updates, diagnostics


def _check_write_targets(
    env_target: Path | None,
    site_key_target: Path | None,
    *,
    force: bool,
) -> tuple[Path | None, Path | None]:
    resolved_env = _validate_output_path(env_target) if env_target is not None else None
    resolved_site = _validate_output_path(site_key_target) if site_key_target is not None else None
    if resolved_env is not None and resolved_env.exists() and not force:
        raise KeyToolError(f"Refusing to overwrite existing env file without --force: {resolved_env}")
    if resolved_site is not None and resolved_site.exists() and not force:
        raise KeyToolError(f"Refusing to overwrite existing site.key without --force: {resolved_site}")
    return resolved_env, resolved_site


def _validate_site_key_file(path: Path, expected_aes_raw: bytes) -> str:
    if not path.is_file():
        raise KeyToolError(f"site.key file does not exist: {path}")
    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(UTF8_BOM) or raw_bytes.startswith(UTF16_BOMS):
        raise KeyToolError(f"site.key must not contain a byte-order mark (BOM): {path}")
    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise KeyToolError(f"site.key must contain ASCII characters only: {path}") from exc
    if "\n" in text or "\r" in text:
        raise KeyToolError(f"site.key must be a single line with no trailing newline or line breaks: {path}")
    if len(text) != 44:
        raise KeyToolError(f"site.key must be exactly 44 base64 characters, got {len(text)}: {path}")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyToolError(f"site.key is not valid standard base64: {path}") from exc
    if len(decoded) != 32:
        raise KeyToolError(f"site.key must decode to 32 bytes, got {len(decoded)}: {path}")
    if decoded != expected_aes_raw:
        raise KeyToolError(
            f"site.key mismatch: site.key sha256={key_fingerprint(decoded)} "
            f"!= INSIEDR_AES_KEY sha256={key_fingerprint(expected_aes_raw)}"
        )
    return key_fingerprint(decoded)


def _validate_agent_config_file(path: Path, expected_aes_raw: bytes) -> str:
    if not path.is_file():
        raise KeyToolError(f"agent_config.json does not exist: {path}")
    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(UTF8_BOM) or raw_bytes.startswith(UTF16_BOMS):
        raise KeyToolError(f"agent_config.json must not contain a byte-order mark (BOM): {path}")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise KeyToolError(f"agent_config.json is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise KeyToolError("agent_config.json root must be a JSON object")

    raw_aes = str(parsed.get("aes_key_base64") or "").strip()
    if not raw_aes:
        raise KeyToolError("agent_config.json has empty aes_key_base64")
    if raw_aes.startswith("dpapi:"):
        return "dpapi-sealed (matches DPAPI format; offline raw comparison skipped)"

    try:
        cfg_bytes = normalize_aes_key(raw_aes)
    except CryptoConfigError as exc:
        raise KeyToolError(f"agent_config.json aes_key_base64 is invalid: {exc}") from exc
    if cfg_bytes != expected_aes_raw:
        raise KeyToolError(
            f"agent_config.json mismatch: aes_key_base64 sha256={key_fingerprint(cfg_bytes)} "
            f"!= INSIEDR_AES_KEY sha256={key_fingerprint(expected_aes_raw)}"
        )
    return f"sha256={key_fingerprint(cfg_bytes)} (matches INSIEDR_AES_KEY)"


def _run_generate(args: argparse.Namespace) -> int:
    now_utc = _utc_now()
    env_target = Path(args.write_env) if args.write_env else None
    site_target = Path(args.write_site_key) if args.write_site_key else None
    resolved_env, resolved_site = _check_write_targets(env_target, site_target, force=args.force)

    raw_aes = secrets.token_bytes(32)
    aes_hex = raw_aes.hex()
    site_b64 = base64.b64encode(raw_aes).decode("ascii")
    aes_fp = key_fingerprint(raw_aes)

    updates: dict[str, str] = {"INSIEDR_AES_KEY": aes_hex}
    diagnostics: list[tuple[str, str, str]] = [
        ("INSIEDR_AES_KEY", "64-char hex (32 bytes)", aes_fp),
    ]

    include_kafka = bool(args.rotate_kafka_key or args.include_optional_keys)
    tpl_path = Path(args.template) if args.template else None
    base_lines, existing_map = _resolve_template_lines(write_env=resolved_env, template_path=tpl_path)

    if args.full_stack:
        fs_updates, fs_diag = _generate_full_stack_updates(existing_map, include_kafka=include_kafka)
        updates.update(fs_updates)
        diagnostics.extend(fs_diag)
    elif include_kafka:
        kafka_raw = secrets.token_bytes(32)
        updates["INSIEDR_KAFKA_RECORD_KEY"] = base64.b64encode(kafka_raw).decode("ascii")
        diagnostics.append(("INSIEDR_KAFKA_RECORD_KEY", "44-char base64 (32 bytes)", key_fingerprint(kafka_raw)))

    if resolved_env is not None:
        if resolved_env.exists() and not args.no_backup:
            bak = _backup_existing_env(resolved_env, now_utc)
            print(f"Backup written: {bak}")
        rendered = _render_env_text(base_lines, updates)
        _write_secure_bytes(resolved_env, rendered.encode("utf-8"))
        print(f"Env file written: {resolved_env}")

    if resolved_site is not None:
        _write_secure_bytes(resolved_site, site_b64.encode("ascii"))
        print(f"Site key written: {resolved_site} (44-char base64, 32 bytes, sha256={aes_fp})")

    print("Generated credential summary (no plaintext emitted):")
    for var_name, fmt_desc, fp in diagnostics:
        print(f"  - {var_name}: {fmt_desc}, sha256={fp}")
    return 0


def _run_rotate(args: argparse.Namespace) -> int:
    now_utc = _utc_now()
    source_env = Path(args.rotate_from).expanduser().resolve()
    source_map = _parse_env_file(source_env)
    old_aes_raw = _resolve_aes_raw_from_env_map(source_map)
    old_fp = key_fingerprint(old_aes_raw)

    if args.expires_at and args.grace_hours is not None:
        raise KeyToolError("Specify either --grace-hours or --expires-at, not both")

    if args.expires_at:
        try:
            exp_dt = parse_tz_aware_utc_timestamp(args.expires_at, field_name="expires_at")
        except CryptoConfigError as exc:
            raise KeyToolError(str(exc)) from exc
        if exp_dt <= now_utc:
            raise KeyToolError("--expires-at must be in the future")
    else:
        grace = 48.0 if args.grace_hours is None else float(args.grace_hours)
        if grace <= 0:
            raise KeyToolError("--grace-hours must be greater than 0")
        exp_dt = now_utc + timedelta(hours=grace)

    expires_iso = exp_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prev_kid = (args.previous_key_id or f"prev-{now_utc:%Y%m%dT%H%M%SZ}").strip()
    if not prev_kid:
        raise KeyToolError("--previous-key-id cannot be empty")
    if prev_kid == "default":
        print(
            "WARNING: Passing --previous-key-id default places 'default' in INSIEDR_PREVIOUS_AES_KEYS. "
            "In server/crypto/aesgcm_plugin.py:85-88, once expires_at passes, any agent sending "
            "key_id='default' (including newly rotated primary-key agents) will fail decryption! "
            "Use a distinct retired ID such as prev-<timestamp>.",
            file=sys.stderr,
        )

    existing_prev_raw = source_map.get("INSIEDR_PREVIOUS_AES_KEYS", "")
    existing_prev = _parse_previous_aes_keys(existing_prev_raw)
    retained_prev: dict[str, dict[str, str]] = {}
    for kid, spec in existing_prev.items():
        if kid == "default":
            print(
                "WARNING: Existing INSIEDR_PREVIOUS_AES_KEYS contains key_id='default', which breaks "
                "primary 'default' agents after expiry (server/crypto/aesgcm_plugin.py:85-88).",
                file=sys.stderr,
            )
        entry_exp = parse_tz_aware_utc_timestamp(spec["expires_at"], field_name="expires_at")
        if args.keep_expired or entry_exp > now_utc:
            retained_prev[kid] = spec

    if prev_kid in retained_prev:
        raise KeyToolError(f"Previous key_id '{prev_kid}' already exists in INSIEDR_PREVIOUS_AES_KEYS")

    retained_prev[prev_kid] = {
        "key": old_aes_raw.hex(),
        "expires_at": expires_iso,
    }

    if args.in_place and args.write_env:
        raise KeyToolError("Specify either --write-env or --in-place, not both")

    env_target = source_env if args.in_place else (Path(args.write_env) if args.write_env else None)
    site_target = Path(args.write_site_key) if args.write_site_key else None
    resolved_env, resolved_site = _check_write_targets(env_target, site_target, force=args.force)

    new_aes_raw = secrets.token_bytes(32)
    new_aes_hex = new_aes_raw.hex()
    new_fp = key_fingerprint(new_aes_raw)
    site_b64 = base64.b64encode(new_aes_raw).decode("ascii")
    serialized_prev = _serialize_previous_aes_keys(retained_prev, args.previous_format)

    updates: dict[str, str] = {
        "INSIEDR_AES_KEY": new_aes_hex,
        "INSIEDR_PREVIOUS_AES_KEYS": serialized_prev,
    }
    diagnostics: list[tuple[str, str, str]] = [
        ("INSIEDR_AES_KEY", "64-char hex (32 bytes)", new_fp),
        (f"INSIEDR_PREVIOUS_AES_KEYS[{prev_kid}]", f"retired until {expires_iso}", old_fp),
    ]

    include_kafka = bool(args.rotate_kafka_key or args.include_optional_keys)
    tpl_path = Path(args.template) if args.template else None
    base_lines, existing_map = _resolve_template_lines(
        write_env=resolved_env,
        template_path=tpl_path,
        fallback_env=source_env,
    )

    if args.full_stack:
        fs_updates, fs_diag = _generate_full_stack_updates(existing_map, include_kafka=include_kafka)
        updates.update(fs_updates)
        diagnostics.extend(fs_diag)
    elif include_kafka:
        kafka_raw = secrets.token_bytes(32)
        updates["INSIEDR_KAFKA_RECORD_KEY"] = base64.b64encode(kafka_raw).decode("ascii")
        diagnostics.append(("INSIEDR_KAFKA_RECORD_KEY", "44-char base64 (32 bytes)", key_fingerprint(kafka_raw)))

    if resolved_env is not None:
        if resolved_env.exists() and not args.no_backup:
            bak = _backup_existing_env(resolved_env, now_utc)
            print(f"Backup written: {bak}")
        rendered = _render_env_text(base_lines, updates)
        _write_secure_bytes(resolved_env, rendered.encode("utf-8"))
        print(f"Rotated env file written: {resolved_env}")
    else:
        print("Dry-run only (pass --write-env PATH or --in-place to write updated .env)")

    if resolved_site is not None:
        _write_secure_bytes(resolved_site, site_b64.encode("ascii"))
        print(f"Site key written: {resolved_site} (44-char base64, 32 bytes, sha256={new_fp})")

    print(f"Rotated AES key summary (retained previous entries: {len(retained_prev)}):")
    for var_name, fmt_desc, fp in diagnostics:
        print(f"  - {var_name}: {fmt_desc}, sha256={fp}")
    return 0


def _validate_strict_prod(env_map: dict[str, str]) -> list[str]:
    errors: list[str] = []

    secret_key = (
        env_map.get("INSIEDR_SECRET_KEY")
        or env_map.get("SECRET_KEY")
        or env_map.get("FLASK_SECRET_KEY")
        or env_map.get("INSIEDR_FLASK_SECRET_KEY")
        or ""
    ).strip()
    if not secret_key or _is_placeholder(secret_key):
        errors.append("INSIEDR_SECRET_KEY must be set to a non-placeholder value in --strict-prod")

    op_key = (env_map.get("INSIEDR_OPERATOR_API_KEY") or "").strip()
    op_roles = (env_map.get("INSIEDR_OPERATOR_ROLES") or "").strip()
    valid_role_keys = []
    for entry in op_roles.split(";"):
        k, sep, _roles = entry.partition(":")
        if sep and len(k.strip()) >= 16 and not _is_placeholder(k.strip()):
            valid_role_keys.append(k.strip())
    if not ((len(op_key) >= 16 and not _is_placeholder(op_key)) or valid_role_keys):
        errors.append("INSIEDR_OPERATOR_API_KEY (>= 16 chars, non-placeholder) or valid INSIEDR_OPERATOR_ROLES required")
    elif op_key and _is_placeholder(op_key):
        errors.append("INSIEDR_OPERATOR_API_KEY is a placeholder value")

    for var_name in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "CLICKHOUSE_PASSWORD"):
        val = (env_map.get(var_name) or "").strip()
        if not val or _is_placeholder(val):
            errors.append(f"{var_name} must be set to a non-placeholder value in --strict-prod")
        elif any(ch in UNSAFE_URL_CHARS for ch in val) or any(ch.isspace() for ch in val):
            errors.append(f"{var_name} contains URL/Compose-unsafe characters ($@:/?#% or whitespace)")

    enroll_tok = (env_map.get("INSIEDR_ENROLLMENT_TOKEN") or "").strip()
    if enroll_tok and _is_placeholder(enroll_tok):
        errors.append("INSIEDR_ENROLLMENT_TOKEN is a placeholder value")

    bearer_tok = (env_map.get("INSIEDR_AGENT_BEARER_TOKEN") or "").strip()
    if bearer_tok and _is_placeholder(bearer_tok):
        errors.append("INSIEDR_AGENT_BEARER_TOKEN is a placeholder value")

    agent_tokens = (env_map.get("INSIEDR_AGENT_TOKENS") or "").strip()
    if agent_tokens:
        if "replace_with_" in agent_tokens.lower() or _is_placeholder(agent_tokens):
            errors.append("INSIEDR_AGENT_TOKENS contains a placeholder value")
        else:
            for entry in agent_tokens.split(";"):
                entry = entry.strip()
                if ":" in entry:
                    p1, p2 = entry.split(":", 1)
                    if _is_placeholder(p1) or _is_placeholder(p2):
                        errors.append("INSIEDR_AGENT_TOKENS contains a placeholder token or agent ID")
                        break

    return errors


def _run_validate(args: argparse.Namespace) -> int:
    if args.env:
        env_path = Path(args.env).expanduser().resolve()
        env_map = _parse_env_file(env_path)
        source_label = str(env_path)
    elif args.from_os_env:
        env_map = dict(os.environ)
        source_label = "os.environ"
    else:
        raise KeyToolError("--validate requires --env PATH or --from-os-env")

    aes_raw = _resolve_aes_raw_from_env_map(env_map)
    aes_fp = key_fingerprint(aes_raw)

    prev_entries: dict[str, dict[str, str]] = {}
    prev_raw = (env_map.get("INSIEDR_PREVIOUS_AES_KEYS") or "").strip()
    if prev_raw:
        prev_entries = _parse_previous_aes_keys(prev_raw)
        if "default" in prev_entries:
            print(
                "WARNING: INSIEDR_PREVIOUS_AES_KEYS contains key_id='default', which breaks primary "
                "'default' agents after expires_at (server/crypto/aesgcm_plugin.py:85-88).",
                file=sys.stderr,
            )

    if args.strict_prod:
        prod_errors = _validate_strict_prod(env_map)
        if prod_errors:
            raise KeyToolError("Strict production validation failed:\n  - " + "\n  - ".join(prod_errors))

    site_msg = None
    if args.site_key:
        site_fp = _validate_site_key_file(Path(args.site_key).expanduser().resolve(), aes_raw)
        site_msg = f"site.key OK (44-char single-line ASCII base64, sha256={site_fp})"

    agent_msg = None
    if args.agent_config:
        agent_status = _validate_agent_config_file(Path(args.agent_config).expanduser().resolve(), aes_raw)
        agent_msg = f"agent_config.json OK ({agent_status})"

    print(f"Validation passed ({source_label}):")
    print(f"  - INSIEDR_AES_KEY: 32 bytes OK, sha256={aes_fp}")
    print(f"  - INSIEDR_PREVIOUS_AES_KEYS: {len(prev_entries)} valid entry/entries")
    if site_msg:
        print(f"  - {site_msg}")
    if agent_msg:
        print(f"  - {agent_msg}")
    if args.strict_prod:
        print("  - --strict-prod checks: OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="InsiEDR cross-repo AES-256-GCM key generation, rotation, and validation utility (zero plaintext output).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Generate fresh AES-256-GCM key (and optional full-stack secrets).")
    mode.add_argument("--rotate-from", metavar="ENV_PATH", help="Rotate INSIEDR_AES_KEY from an existing .env file.")
    mode.add_argument("--validate", action="store_true", help="Validate .env/environment, previous keys, site.key, and agent_config.json.")

    parser.add_argument("--write-env", metavar="PATH", help="Target .env file path to write/update (0600, BOM-free LF).")
    parser.add_argument("--in-place", action="store_true", help="With --rotate-from, update ENV_PATH in place (requires --force).")
    parser.add_argument("--write-site-key", metavar="PATH", help="Write 44-char single-line ASCII base64 site.key (0600, no trailing newline).")
    parser.add_argument("--template", metavar="PATH", help="Template .env file to preserve comments/settings when creating .env.")
    parser.add_argument(
        "--full-stack",
        action="store_true",
        help="Also generate/rotate hex-only DB/Redis/ClickHouse passwords, INSIEDR_SECRET_KEY, INSIEDR_OPERATOR_API_KEY, and INSIEDR_ENROLLMENT_TOKEN.",
    )
    parser.add_argument(
        "--include-optional-keys",
        action="store_true",
        help="Also generate/rotate optional INSIEDR_KAFKA_RECORD_KEY (never touches INSIEDR_JOURNAL_KEY).",
    )
    parser.add_argument(
        "--rotate-kafka-key",
        action="store_true",
        help="Explicitly generate/rotate INSIEDR_KAFKA_RECORD_KEY (32-byte base64).",
    )
    parser.add_argument("--force", action="store_true", help="Allow overwriting existing --write-env or --write-site-key targets.")
    parser.add_argument("--no-backup", action="store_true", help="Skip timestamped .bak.<UTC> backup when overwriting an existing .env.")

    parser.add_argument("--grace-hours", type=float, default=None, help="Rotation grace window in hours (default: 48.0).")
    parser.add_argument("--expires-at", metavar="ISO_UTC", help="Explicit timezone-aware UTC expiry timestamp (e.g. 2026-12-08T04:00:00Z).")
    parser.add_argument("--previous-key-id", metavar="STR", default=None, help="Retired key ID for INSIEDR_PREVIOUS_AES_KEYS (default: prev-<UTC>).")
    parser.add_argument("--previous-format", choices=("json", "comma"), default="json", help="Format for INSIEDR_PREVIOUS_AES_KEYS (default: json).")
    parser.add_argument("--keep-expired", action="store_true", help="Retain already-expired entries in INSIEDR_PREVIOUS_AES_KEYS during rotation.")

    parser.add_argument("--env", metavar="PATH", help="Path to .env file for --validate.")
    parser.add_argument("--from-os-env", action="store_true", help="Validate os.environ when --env is not specified.")
    parser.add_argument("--site-key", metavar="PATH", help="Validate site.key format and parity against INSIEDR_AES_KEY.")
    parser.add_argument("--agent-config", metavar="PATH", help="Validate agent_config.json format and aes_key_base64 parity.")
    parser.add_argument("--strict-prod", action="store_true", help="Enforce production credential and URL-safe password checks.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.generate:
            return _run_generate(args)
        if args.rotate_from:
            return _run_rotate(args)
        if args.validate:
            return _run_validate(args)
    except KeyToolError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
