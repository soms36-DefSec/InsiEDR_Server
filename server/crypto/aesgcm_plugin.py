from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from shared.crypto_utils import b64decode, normalize_aes_key
from shared.protocol import CRYPTO_SCHEME_AESGCM


AES_GCM_AAD = b"insiedr.agent.telemetry.v2"


class AESGCMPluginError(ValueError):
    pass


def _parse_expiry(raw: Any, default_ttl_hours: int) -> datetime:
    if raw is None or raw == "":
        return datetime.now(timezone.utc) + timedelta(hours=max(1, default_ttl_hours))
    if isinstance(raw, datetime):
        dt = raw
    else:
        dt = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AESGCMPlugin:
    scheme = CRYPTO_SCHEME_AESGCM

    def __init__(
        self,
        key: bytes | str,
        previous_keys: Mapping[str, Any] | None = None,
        *,
        default_previous_ttl_hours: int = 24,
    ) -> None:
        self.key = normalize_aes_key(key)
        self._aesgcm = AESGCM(self.key)
        self._previous_ciphers: dict[str, tuple[AESGCM, datetime]] = {}
        if previous_keys:
            for kid, spec in previous_keys.items():
                try:
                    if isinstance(spec, Mapping):
                        mat = spec.get("key") or spec.get("material")
                        expires_at = _parse_expiry(spec.get("expires_at"), default_previous_ttl_hours)
                    elif isinstance(spec, tuple) and len(spec) == 2:
                        mat, exp = spec
                        expires_at = _parse_expiry(exp, default_previous_ttl_hours)
                    else:
                        mat = spec
                        expires_at = _parse_expiry(None, default_previous_ttl_hours)
                    if mat is None:
                        continue
                    self._previous_ciphers[str(kid)] = (AESGCM(normalize_aes_key(mat)), expires_at)
                except Exception:
                    continue

    def validate_envelope(self, envelope: Mapping[str, object]) -> None:
        """Validate required cipher-specific fields for AES-256-GCM."""
        for field in ("key_id", "nonce", "ciphertext"):
            if not envelope.get(field):
                raise AESGCMPluginError(f"missing envelope field: {field}")

    def decrypt(self, envelope: Mapping[str, object]) -> bytes:
        if envelope.get("scheme") != self.scheme:
            raise AESGCMPluginError("wrong scheme")
        try:
            nonce = b64decode(str(envelope["nonce"]))
            ciphertext = b64decode(str(envelope["ciphertext"]))
        except KeyError as exc:
            raise AESGCMPluginError(f"missing field: {exc}") from exc
        except Exception as exc:
            raise AESGCMPluginError("decryption failed") from exc

        now = datetime.now(timezone.utc)
        key_id = str(envelope.get("key_id") or "")
        # Try explicit non-expired historical key_id first during bounded rotation recovery
        if key_id and key_id in self._previous_ciphers:
            cipher, expires_at = self._previous_ciphers[key_id]
            if now >= expires_at:
                raise AESGCMPluginError(f"historical AES key '{key_id}' expired at {expires_at.isoformat()}")
            try:
                return cipher.decrypt(nonce, ciphertext, AES_GCM_AAD)
            except Exception:
                pass

        try:
            return self._aesgcm.decrypt(nonce, ciphertext, AES_GCM_AAD)
        except Exception as primary_exc:
            # Fallback only across non-expired historical keys in the rotation keyring
            for cipher, expires_at in self._previous_ciphers.values():
                if now >= expires_at:
                    continue
                try:
                    return cipher.decrypt(nonce, ciphertext, AES_GCM_AAD)
                except Exception:
                    continue
            raise AESGCMPluginError("decryption failed") from primary_exc
