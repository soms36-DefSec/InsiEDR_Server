#!/bin/sh
set -e

if [ ! -f /etc/nginx/certs/server.crt ] || [ ! -f /etc/nginx/certs/server.key ]; then
    echo "[InsiEDR Nginx] No TLS certificates found in /etc/nginx/certs. Provisioning development self-signed certificate..."
    which openssl >/dev/null 2>&1 || apk add --no-cache openssl
    mkdir -p /etc/nginx/certs
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout /etc/nginx/certs/server.key \
        -out /etc/nginx/certs/server.crt \
        -subj "/CN=localhost/O=InsiEDR Dev"
    echo "[InsiEDR Nginx] Generated development self-signed certificate in /etc/nginx/certs."
fi

# ---------------------------------------------------------------------------
# F6: one shared dashboard with no login. Network-level protection replaces it:
# dashboard paths are allowed only from DASHBOARD_ALLOW_CIDRS (comma or space
# separated, e.g. "172.16.22.0/24,172.16.22.198"). Agent ingest paths are not
# affected. When unset, everything is allowed so a deploy never locks the owner
# out, and a loud warning is logged.
# ---------------------------------------------------------------------------
ALLOW_FILE="${DASHBOARD_ALLOW_FILE:-/etc/nginx/dashboard-allow.conf}"
render_dashboard_allow() {
    cidrs=$(printf '%s' "${DASHBOARD_ALLOW_CIDRS:-}" | tr ',;' '  ')
    rules=""
    count=0
    for cidr in $cidrs; do
        if ! printf '%s' "$cidr" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$|^[0-9a-fA-F]*:[0-9a-fA-F:]*(/[0-9]{1,3})?$'; then
            echo "[InsiEDR Nginx] ERROR: ignoring invalid DASHBOARD_ALLOW_CIDRS entry '$cidr'" >&2
            continue
        fi
        rules="${rules}allow ${cidr};
"
        count=$((count + 1))
    done
    if [ "$count" -eq 0 ]; then
        if [ -n "${DASHBOARD_ALLOW_CIDRS:-}" ]; then
            echo "[InsiEDR Nginx] ERROR: DASHBOARD_ALLOW_CIDRS has no valid entries; falling back to allow-all." >&2
        fi
        echo "[InsiEDR Nginx] ######################################################################" >&2
        echo "[InsiEDR Nginx] WARNING: DASHBOARD_ALLOW_CIDRS is not set. The dashboard (which can"  >&2
        echo "[InsiEDR Nginx] WARNING: isolate and terminate endpoints, with no login) is reachable"   >&2
        echo "[InsiEDR Nginx] WARNING: from EVERY address, including the lab PCs. Set it to the admin" >&2
        echo "[InsiEDR Nginx] WARNING: PCs, e.g. DASHBOARD_ALLOW_CIDRS=172.16.22.0/24, in .env."        >&2
        echo "[InsiEDR Nginx] ######################################################################" >&2
        printf '# DASHBOARD_ALLOW_CIDRS unset: dashboard open to all addresses\nallow all;\n' > "$ALLOW_FILE"
        return
    fi
    {
        echo "# Rendered by entrypoint.sh from DASHBOARD_ALLOW_CIDRS"
        echo "allow 127.0.0.1;"
        printf '%s' "$rules"
        echo "deny all;"
    } > "$ALLOW_FILE"
    echo "[InsiEDR Nginx] Dashboard allow-list: $count CIDR(s) from DASHBOARD_ALLOW_CIDRS; all other addresses get 403."
}
render_dashboard_allow

if [ "${INSIEDR_NGINX_CHECK_ONLY:-false}" = "true" ]; then
    exec nginx -t
fi

if [ "${INSIEDR_PRESENTATION_MODE:-false}" = "true" ]; then
    sed 's#set \$upstream_backend "http://backend:5000";#set \$upstream_backend "http://presentation-gateway:5000";#' \
        /etc/nginx/nginx.conf > /tmp/nginx-presentation.conf
    echo "[InsiEDR Nginx] Serving isolated scenario website through the main dashboard URL."
    exec nginx -c /tmp/nginx-presentation.conf -g "daemon off;"
fi

exec nginx -g "daemon off;"
