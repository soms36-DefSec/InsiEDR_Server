"""Tests for scripts/generate_keys.py cross-repo key generation, rotation, and validation."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from scripts import generate_keys
from server.config import ServerConfig
from server.crypto.aesgcm_plugin import AES_GCM_AAD, AESGCMPlugin
from shared.crypto_utils import b64encode, key_fingerprint
from shared.protocol import CRYPTO_SCHEME_AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_env(path: Path) -> dict[str, str]:
    return generate_keys._parse_env_file(path)


def test_generate_writes_matching_env_and_site_key_without_plaintext_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / ".env"
    site_key = tmp_path / "site.key"

    rc = generate_keys.main(
        [
            "--generate",
            "--write-env",
            str(env_file),
            "--write-site-key",
            str(site_key),
        ]
    )
    assert rc == 0

    captured = capsys.readouterr()
    combined_out = captured.out + captured.err

    site_bytes = site_key.read_bytes()
    assert not site_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\n" not in site_bytes and b"\r" not in site_bytes
    site_text = site_bytes.decode("ascii")
    assert len(site_text) == 44
    raw_from_site = base64.b64decode(site_text, validate=True)
    assert len(raw_from_site) == 32

    env_bytes = env_file.read_bytes()
    assert not env_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in env_bytes
    env_map = _parse_env(env_file)
    aes_hex = env_map["INSIEDR_AES_KEY"]
    assert len(aes_hex) == 64
    assert bytes.fromhex(aes_hex) == raw_from_site

    expected_fp = key_fingerprint(raw_from_site)
    assert f"sha256={expected_fp}" in captured.out
    assert aes_hex not in combined_out
    assert site_text not in combined_out

    if os.name != "nt":
        assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(site_key.stat().st_mode) == 0o600


def test_generate_full_stack_updates_template_dsns_and_never_touches_journal_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / ".env.new"
    site_key = tmp_path / "site.key"
    template_file = REPO_ROOT / ".env.example"

    rc = generate_keys.main(
        [
            "--generate",
            "--full-stack",
            "--include-optional-keys",
            "--template",
            str(template_file),
            "--write-env",
            str(env_file),
            "--write-site-key",
            str(site_key),
        ]
    )
    assert rc == 0

    captured = capsys.readouterr()
    combined_out = captured.out + captured.err
    env_map = _parse_env(env_file)

    secret_vars = (
        "INSIEDR_AES_KEY",
        "POSTGRES_PASSWORD",
        "CLICKHOUSE_PASSWORD",
        "INSIEDR_CLICKHOUSE_PASSWORD",
        "REDIS_PASSWORD",
        "INSIEDR_SECRET_KEY",
        "INSIEDR_OPERATOR_API_KEY",
        "INSIEDR_ENROLLMENT_TOKEN",
    )
    for var in secret_vars:
        val = env_map[var]
        assert len(val) == 64
        assert all(ch in "0123456789abcdef" for ch in val)
        assert val not in combined_out

    assert f":{env_map['POSTGRES_PASSWORD']}@" in env_map["INSIEDR_DATABASE_DSN"]
    assert env_map["INSIEDR_CLICKHOUSE_PASSWORD"] == env_map["CLICKHOUSE_PASSWORD"]
    assert env_map.get("INSIEDR_JOURNAL_KEY", "") == ""

    kafka_b64 = env_map["INSIEDR_KAFKA_RECORD_KEY"]
    assert len(base64.b64decode(kafka_b64, validate=True)) == 32
    assert kafka_b64 not in combined_out
    assert "# INSIEDR SERVER - PRODUCTION ENVIRONMENT CONFIGURATION TEMPLATE" in env_file.read_text(encoding="utf-8")


def test_overwrite_requires_force_creates_backup_and_blocks_protected_paths(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    site_key = tmp_path / "site.key"
    assert generate_keys.main(["--generate", "--write-env", str(env_file), "--write-site-key", str(site_key)]) == 0
    old_aes = _parse_env(env_file)["INSIEDR_AES_KEY"]

    # Refuses overwrite without --force
    assert generate_keys.main(["--generate", "--write-env", str(env_file)]) == 1
    assert generate_keys.main(["--generate", "--write-site-key", str(site_key)]) == 1

    # With --force, creates .bak.<UTC> and writes new secrets
    assert (
        generate_keys.main(
            ["--generate", "--force", "--write-env", str(env_file), "--write-site-key", str(site_key)]
        )
        == 0
    )
    backups = list(tmp_path.glob(".env.bak.*"))
    assert len(backups) == 1
    assert _parse_env(backups[0])["INSIEDR_AES_KEY"] == old_aes
    assert _parse_env(env_file)["INSIEDR_AES_KEY"] != old_aes

    # Refuses protected template names and .git paths
    assert generate_keys.main(["--generate", "--write-env", str(tmp_path / ".env.example")]) == 1
    assert generate_keys.main(["--generate", "--write-site-key", str(tmp_path / "agent_config.json.example")]) == 1
    assert generate_keys.main(["--generate", "--write-env", str(tmp_path / ".git" / "secret.env")]) == 1


def test_rotate_from_env_integrates_with_server_config_and_aesgcm_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env_v1 = tmp_path / ".env"
    site_v1 = tmp_path / "site.v1.key"
    assert generate_keys.main(["--generate", "--write-env", str(env_v1), "--write-site-key", str(site_v1)]) == 0
    old_aes_hex = _parse_env(env_v1)["INSIEDR_AES_KEY"]
    old_aes_raw = bytes.fromhex(old_aes_hex)
    capsys.readouterr()

    env_v2 = tmp_path / ".env.new"
    site_v2 = tmp_path / "site.v2.key"
    rc = generate_keys.main(
        [
            "--rotate-from",
            str(env_v1),
            "--grace-hours",
            "48",
            "--previous-key-id",
            "prev-rot-test",
            "--write-env",
            str(env_v2),
            "--write-site-key",
            str(site_v2),
        ]
    )
    assert rc == 0

    captured = capsys.readouterr()
    combined = captured.out + captured.err
    env2_map = _parse_env(env_v2)
    new_aes_hex = env2_map["INSIEDR_AES_KEY"]
    new_aes_raw = bytes.fromhex(new_aes_hex)
    assert new_aes_raw != old_aes_raw
    assert new_aes_hex not in combined
    assert old_aes_hex not in combined
    assert site_v2.read_text(encoding="ascii") not in combined

    monkeypatch.setenv("INSIEDR_ENVIRONMENT", "development")
    monkeypatch.setenv("INSIEDR_AES_KEY", new_aes_hex)
    monkeypatch.setenv("INSIEDR_PREVIOUS_AES_KEYS", env2_map["INSIEDR_PREVIOUS_AES_KEYS"])

    cfg = ServerConfig()
    cfg.validate_configuration()
    loaded_prev = cfg.load_previous_aes_keys()
    assert "prev-rot-test" in loaded_prev

    plugin = AESGCMPlugin(cfg.load_aes_key(), previous_keys=loaded_prev)

    # Old-key envelope decrypts via previous_keys
    old_nonce = os.urandom(12)
    old_ct = AESGCM(old_aes_raw).encrypt(old_nonce, b'{"ok":"old"}', AES_GCM_AAD)
    assert (
        plugin.decrypt(
            {
                "scheme": CRYPTO_SCHEME_AESGCM,
                "key_id": "prev-rot-test",
                "nonce": b64encode(old_nonce),
                "ciphertext": b64encode(old_ct),
            }
        )
        == b'{"ok":"old"}'
    )

    # New-key envelope decrypts via primary key with key_id="default"
    new_nonce = os.urandom(12)
    new_ct = AESGCM(new_aes_raw).encrypt(new_nonce, b'{"ok":"new"}', AES_GCM_AAD)
    assert (
        plugin.decrypt(
            {
                "scheme": CRYPTO_SCHEME_AESGCM,
                "key_id": "default",
                "nonce": b64encode(new_nonce),
                "ciphertext": b64encode(new_ct),
            }
        )
        == b'{"ok":"new"}'
    )


def test_rotate_warns_on_default_key_id_and_prunes_expired_entries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    future_iso = (datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    expired_hex = hashlib.sha256(b"expired").hexdigest()
    active_prev_hex = hashlib.sha256(b"active-prev").hexdigest()
    current_hex = hashlib.sha256(b"current").hexdigest()

    env_file = tmp_path / ".env"
    prev_json = json.dumps(
        {
            "prev-expired": {"key": expired_hex, "expires_at": past_iso},
            "prev-live": {"key": active_prev_hex, "expires_at": future_iso},
        },
        separators=(",", ":"),
    )
    env_file.write_text(
        f"INSIEDR_AES_KEY={current_hex}\nINSIEDR_PREVIOUS_AES_KEYS='{prev_json}'\n",
        encoding="utf-8",
    )

    out_comma = tmp_path / ".env.comma"
    rc = generate_keys.main(
        [
            "--rotate-from",
            str(env_file),
            "--previous-key-id",
            "default",
            "--previous-format",
            "comma",
            "--expires-at",
            future_iso,
            "--write-env",
            str(out_comma),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "aesgcm_plugin.py" in captured.err
    assert "default" in captured.err

    comma_val = _parse_env(out_comma)["INSIEDR_PREVIOUS_AES_KEYS"]
    assert "prev-expired" not in comma_val
    assert "prev-live" in comma_val
    assert f"default:{current_hex}@{future_iso}" in comma_val


def test_validate_catches_bad_site_key_bom_multiline_previous_keys_and_strict_prod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / ".env"
    site_key = tmp_path / "site.key"
    assert (
        generate_keys.main(
            [
                "--generate",
                "--full-stack",
                "--write-env",
                str(env_file),
                "--write-site-key",
                str(site_key),
            ]
        )
        == 0
    )
    env_map = _parse_env(env_file)
    aes_b64 = site_key.read_text(encoding="ascii")

    agent_cfg = tmp_path / "agent_config.json"
    agent_cfg.write_text(json.dumps({"aes_key_base64": aes_b64}), encoding="utf-8")

    # .env.example template retains placeholder INSIEDR_AGENT_TOKENS, which --strict-prod catches
    assert (
        generate_keys.main(
            [
                "--validate",
                "--env",
                str(env_file),
                "--strict-prod",
            ]
        )
        == 1
    )

    # Replace placeholder INSIEDR_AGENT_TOKENS with a generated non-placeholder token
    env_text = env_file.read_text(encoding="utf-8").replace(
        f"INSIEDR_AGENT_TOKENS={env_map['INSIEDR_AGENT_TOKENS']}",
        f"INSIEDR_AGENT_TOKENS=AGENT-001:{os.urandom(16).hex()}",
    )
    env_file.write_text(env_text, encoding="utf-8")

    # Valid full-stack + site.key + agent_config + strict-prod passes
    assert (
        generate_keys.main(
            [
                "--validate",
                "--env",
                str(env_file),
                "--site-key",
                str(site_key),
                "--agent-config",
                str(agent_cfg),
                "--strict-prod",
            ]
        )
        == 0
    )

    # DPAPI-sealed agent_config passes
    agent_cfg.write_text(json.dumps({"aes_key_base64": "dpapi:AAAA"}), encoding="utf-8")
    assert generate_keys.main(["--validate", "--env", str(env_file), "--agent-config", str(agent_cfg)]) == 0

    # Mismatched site.key fails
    wrong_site = tmp_path / "wrong.site.key"
    wrong_site.write_bytes(base64.b64encode(os.urandom(32)))
    assert generate_keys.main(["--validate", "--env", str(env_file), "--site-key", str(wrong_site)]) == 1

    # UTF-8 BOM in site.key fails
    bom_site = tmp_path / "bom.site.key"
    bom_site.write_bytes(b"\xef\xbb\xbf" + aes_b64.encode("ascii"))
    assert generate_keys.main(["--validate", "--env", str(env_file), "--site-key", str(bom_site)]) == 1

    # Multiline / trailing-newline site.key fails
    nl_site = tmp_path / "nl.site.key"
    nl_site.write_bytes((aes_b64 + "\n").encode("ascii"))
    assert generate_keys.main(["--validate", "--env", str(env_file), "--site-key", str(nl_site)]) == 1

    # Naive / undated INSIEDR_PREVIOUS_AES_KEYS fails
    bad_prev_env = tmp_path / ".env.badprev"
    bad_prev_env.write_text(
        f"INSIEDR_AES_KEY={env_map['INSIEDR_AES_KEY']}\n"
        f"INSIEDR_PREVIOUS_AES_KEYS=prev-1:{env_map['INSIEDR_AES_KEY']}@2026-12-08T00:00:00\n",
        encoding="utf-8",
    )
    assert generate_keys.main(["--validate", "--env", str(bad_prev_env)]) == 1

    undated_prev_env = tmp_path / ".env.undated"
    undated_prev_env.write_text(
        f"INSIEDR_AES_KEY={env_map['INSIEDR_AES_KEY']}\n"
        f"INSIEDR_PREVIOUS_AES_KEYS=prev-1:{env_map['INSIEDR_AES_KEY']}\n",
        encoding="utf-8",
    )
    assert generate_keys.main(["--validate", "--env", str(undated_prev_env)]) == 1

    # --strict-prod rejects placeholder or URL-unsafe DB passwords
    unsafe_env = tmp_path / ".env.unsafe"
    unsafe_text = env_file.read_text(encoding="utf-8").replace(
        f"POSTGRES_PASSWORD={env_map['POSTGRES_PASSWORD']}",
        "POSTGRES_PASSWORD=pass$word@123",
    )
    unsafe_env.write_text(unsafe_text, encoding="utf-8")
    assert generate_keys.main(["--validate", "--env", str(unsafe_env), "--strict-prod"]) == 1

    placeholder_env = tmp_path / ".env.placeholder"
    placeholder_env.write_text(
        f"INSIEDR_AES_KEY={env_map['INSIEDR_AES_KEY']}\n"
        "INSIEDR_SECRET_KEY=REPLACE_WITH_SECRET\n"
        "INSIEDR_OPERATOR_API_KEY=short\n",
        encoding="utf-8",
    )
    assert generate_keys.main(["--validate", "--env", str(placeholder_env), "--strict-prod"]) == 1

    # --from-os-env validates environment variables and warns on default key_id
    capsys.readouterr()
    monkeypatch.setenv("INSIEDR_AES_KEY", env_map["INSIEDR_AES_KEY"])
    monkeypatch.setenv("INSIEDR_PREVIOUS_AES_KEYS", f"default:{env_map['INSIEDR_AES_KEY']}@2099-01-01T00:00:00Z")
    assert generate_keys.main(["--validate", "--from-os-env"]) == 0
    assert "aesgcm_plugin.py" in capsys.readouterr().err
