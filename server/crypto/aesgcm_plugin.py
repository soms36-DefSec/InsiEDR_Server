from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from shared.crypto_utils import CryptoConfigError, b64decode, normalize_aes_key, parse_tz_aware_utc_timestamp
from shared.protocol import CRYPTO_SCHEME_AESGCM


AES_GCM_AAD = b"insiedr.agent.telemetry.v2"


class AESGCMPluginError(ValueError):
    pass


def _utc_now() -> datetime:
    """Single clock seam for deterministic expiry boundary testing."""
    return datetime.now(timezone.utc)


def _parse_expiry(raw: Any, *, field_name: str = "expires_at") -> datetime:
    try:
        return parse_tz_aware_utc_timestamp(raw, field_name=field_name)
    except CryptoConfigError as exc:
        raise AESGCMPluginError(str(exc)) from exc


class AESGCMPlugin:
    scheme = CRYPTO_SCHEME_AESGCM

    def __init__(
        self,
        key: bytes | str,
        previous_keys: Mapping[str, Any] | None = None,
    ) -> None:
        self.key = normalize_aes_key(key)
        self._aesgcm = AESGCM(self.key)
        self._previous_ciphers: dict[str, tuple[AESGCM, datetime]] = {}
        if previous_keys:
            for kid, spec in previous_keys.items():
                kid_str = str(kid).strip()
                if not kid_str:
                    raise AESGCMPluginError("historical AES key identifier cannot be empty")
                if isinstance(spec, Mapping):
                    mat = spec.get("key") or spec.get("material")
                    exp = spec.get("expires_at")
                elif isinstance(spec, tuple) and len(spec) == 2:
                    mat, exp = spec
                else:
                    raise AESGCMPluginError(
                        f"historical AES key '{kid_str}' must provide explicit 'key' and timezone-aware 'expires_at'"
                    )
                if mat is None:
                    raise AESGCMPluginError(f"historical AES key '{kid_str}' is missing key material")
                expires_at = _parse_expiry(exp, field_name=f"previous_keys['{kid_str}'].expires_at")
                try:
                    cipher = AESGCM(normalize_aes_key(mat))
                except CryptoConfigError as exc:
                    raise AESGCMPluginError(f"historical AES key '{kid_str}' has invalid material: {exc}") from exc
                self._previous_ciphers[kid_str] = (cipher, expires_at)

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

        now = _utc_now()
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
