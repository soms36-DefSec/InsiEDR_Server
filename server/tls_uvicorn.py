"""Uvicorn TLS 1.3 launcher that configures OpenSSL Ciphersuites before `ssl` initializes."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

TLS13_CIPHERSUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"


def _ensure_openssl_conf() -> Path:
    existing = os.environ.get("OPENSSL_CONF")
    if existing and Path(existing).is_file():
        return Path(existing)
    cnf_dir = Path(tempfile.gettempdir())
    cnf_path = cnf_dir / f"insiedr_openssl_tls13_{os.getpid()}.cnf"
    cnf_path.write_text(
        (
            "openssl_conf = openssl_init\n\n"
            "[openssl_init]\n"
            "ssl_conf = ssl_sect\n\n"
            "[ssl_sect]\n"
            "system_default = system_default_sect\n\n"
            "[system_default_sect]\n"
            f"Ciphersuites = {TLS13_CIPHERSUITES}\n"
        ),
        encoding="ascii",
    )
    os.environ["OPENSSL_CONF"] = str(cnf_path)
    return cnf_path


_BOOTSTRAPPED_CONF = _ensure_openssl_conf()

import argparse  # noqa: E402


def main(argv: list[str] | None = None) -> None:
    cnf_path = _ensure_openssl_conf()

    parser = argparse.ArgumentParser(description="Run InsiEDR Uvicorn server with strict TLS 1.3 ciphersuites")
    parser.add_argument("--app", default="server.app:app")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--certfile", default=os.environ.get("INSIEDR_SSL_CERTFILE") or os.environ.get("SSL_CERTFILE", ""))
    parser.add_argument("--keyfile", default=os.environ.get("INSIEDR_SSL_KEYFILE") or os.environ.get("SSL_KEYFILE", ""))
    parser.add_argument("--ca-certs", default=os.environ.get("INSIEDR_SSL_CA_CERTS", ""))
    parser.add_argument("--ws-max-size", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--ws-max-queue", type=int, default=16)
    args = parser.parse_args(argv)

    if args.certfile:
        os.environ["INSIEDR_SSL_CERTFILE"] = args.certfile
    if args.keyfile:
        os.environ["INSIEDR_SSL_KEYFILE"] = args.keyfile
    if args.ca_certs:
        os.environ["INSIEDR_SSL_CA_CERTS"] = args.ca_certs

    import uvicorn
    from server.tls import build_tls13_ssl_context, uvicorn_tls13_kwargs

    ssl_kwargs = uvicorn_tls13_kwargs(strict_ciphersuites=True)
    if args.certfile and args.keyfile:
        # Validate immediately on startup so misconfigured OpenSSL fails fast before binding.
        build_tls13_ssl_context(args.certfile, args.keyfile, ca_certs=args.ca_certs or None, strict_ciphersuites=True)

    try:
        uvicorn.run(
            args.app,
            host=args.host,
            port=args.port,
            workers=1,
            ws="websockets",
            ws_max_size=args.ws_max_size,
            ws_max_queue=args.ws_max_queue,
            timeout_graceful_shutdown=60,
            **ssl_kwargs,
        )
    finally:
        if cnf_path.name.startswith("insiedr_openssl_tls13_"):
            cnf_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
