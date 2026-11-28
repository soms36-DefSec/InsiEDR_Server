"""TLS 1.3 wire security helpers for Uvicorn and Python SSL servers."""
from __future__ import annotations

import os
import ssl
from pathlib import Path
from typing import Any

TLS13_CIPHER_SUITES: tuple[str, ...] = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)
TLS13_CIPHERS_STRING: str = ":".join(TLS13_CIPHER_SUITES)


def get_active_tls13_ciphersuites(ctx: ssl.SSLContext) -> list[str]:
    """Return all active TLS 1.3 cipher suite names on an SSLContext."""
    return [c["name"] for c in ctx.get_ciphers() if c.get("protocol") == "TLSv1.3"]


def verify_tls13_ciphersuites_enforced(ctx: ssl.SSLContext) -> list[str]:
    """Fail closed unless only approved TLS 1.3 cipher suites are enabled on `ctx`."""
    active = get_active_tls13_ciphersuites(ctx)
    disallowed = [name for name in active if name not in TLS13_CIPHER_SUITES]
    if not active or disallowed:
        raise RuntimeError(
            "OpenSSL runtime still permits disallowed TLS 1.3 cipher suites "
            f"({disallowed or 'none active'}). Launch TLS server via "
            "'python -m server.tls_uvicorn' or configure OPENSSL_CONF with "
            "write_openssl_tls13_cnf() before importing ssl."
        )
    return active


def build_tls13_ssl_context(
    certfile: str | os.PathLike[str],
    keyfile: str | os.PathLike[str] | None = None,
    *,
    password: str | None = None,
    ca_certs: str | os.PathLike[str] | None = None,
    cert_reqs: int = ssl.CERT_NONE,
    alpn_protocols: list[str] | None = None,
    strict_ciphersuites: bool = True,
) -> ssl.SSLContext:
    """Create a server SSLContext restricted to TLS 1.3 and approved suites when strict."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile, password=password)
    ctx.verify_mode = ssl.VerifyMode(cert_reqs)
    if ca_certs:
        ctx.load_verify_locations(ca_certs)
    if alpn_protocols:
        ctx.set_alpn_protocols(alpn_protocols)
    if strict_ciphersuites:
        verify_tls13_ciphersuites_enforced(ctx)
    return ctx


def write_openssl_tls13_cnf(
    dest_path: str | os.PathLike[str],
    *,
    min_protocol_tls13: bool = False,
) -> Path:
    """Write an OpenSSL config file restricting TLS 1.3 ciphersuites to the approved set.

    `min_protocol_tls13` defaults to False so outbound TLS 1.2 clients (e.g. Postgres/Redis)
    remain functional while TLS 1.3 contexts enforce the two approved suites and server
    contexts lock `minimum_version = TLSv1_3`.
    """
    p = Path(dest_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "openssl_conf = openssl_init",
        "",
        "[openssl_init]",
        "ssl_conf = ssl_sect",
        "",
        "[ssl_sect]",
        "system_default = system_default_sect",
        "",
        "[system_default_sect]",
    ]
    if min_protocol_tls13:
        lines.extend(["MinProtocol = TLSv1.3", "MaxProtocol = TLSv1.3"])
    lines.append(f"Ciphersuites = {TLS13_CIPHERS_STRING}")
    p.write_text("\n".join(lines) + "\n", encoding="ascii")
    return p


def uvicorn_tls13_kwargs(*, strict_ciphersuites: bool = True) -> dict[str, Any]:
    """Return Uvicorn SSL keyword arguments enforcing TLS 1.3 when certificates are configured."""
    certfile = os.environ.get("INSIEDR_SSL_CERTFILE") or os.environ.get("SSL_CERTFILE")
    keyfile = os.environ.get("INSIEDR_SSL_KEYFILE") or os.environ.get("SSL_KEYFILE")
    if not certfile or not keyfile:
        return {}

    def _ssl_context_factory(config_obj: Any, _default_factory: Any) -> ssl.SSLContext:
        return build_tls13_ssl_context(
            certfile=config_obj.ssl_certfile,
            keyfile=config_obj.ssl_keyfile,
            password=getattr(config_obj, "ssl_keyfile_password", None),
            ca_certs=getattr(config_obj, "ssl_ca_certs", None),
            cert_reqs=getattr(config_obj, "ssl_cert_reqs", ssl.CERT_NONE),
            strict_ciphersuites=strict_ciphersuites,
        )

    kwargs: dict[str, Any] = {
        "ssl_certfile": certfile,
        "ssl_keyfile": keyfile,
        "ssl_version": ssl.PROTOCOL_TLS_SERVER,
        "ssl_context_factory": _ssl_context_factory,
    }
    ca_certs = os.environ.get("INSIEDR_SSL_CA_CERTS")
    if ca_certs:
        kwargs["ssl_ca_certs"] = ca_certs
    return kwargs
