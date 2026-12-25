#!/bin/bash
# Uninstall Anubis WAF and restore cPanel Apache/ea-nginx proxy config.

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: Please run this script as root." >&2
    exit 1
fi

NGINX_CONF="/etc/nginx/conf.d/includes-optional/cpanel-proxy.conf"
NGINX_BACKUP="/opt/anubis-waf/cpanel-proxy.conf.orig"

echo "========================================================================"
# 1. RESTORE DEFAULT NGINX CPANEL PROXY DATA (BEFORE REMOVING /opt/anubis-waf)
# ========================================================================
echo "Step 1: Restoring cPanel Nginx proxy configuration..."
mkdir -p "$(dirname "$NGINX_CONF")"

if [[ -f "$NGINX_BACKUP" ]]; then
    cp -a "$NGINX_BACKUP" "$NGINX_CONF"
    echo "-> Restored original ${NGINX_CONF} from ${NGINX_BACKUP}."
else
    echo "-> Backup ${NGINX_BACKUP} not found; writing standard cPanel proxy fallback."
    cat << 'EOF' > "$NGINX_CONF"
proxy_hide_header Upgrade;
proxy_http_version 1.0;

# Headers
proxy_set_header Accept-Encoding "";
proxy_set_header Connection "";
proxy_set_header Host $host;
proxy_set_header Proxy "";
proxy_set_header Referer $http_referer;

set $forwarded_host $host;
if ($CPANEL_SERVICE_SUBDOMAIN) {
    set $forwarded_host "";
}

# X headers
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Host $forwarded_host;
proxy_set_header X-Forwarded-Port $server_port;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Server $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
proxy_set_header CF-Visitor $http_cf_visitor;

# Timeouts & buffers
proxy_connect_timeout 300s;
proxy_read_timeout 300s;
proxy_send_timeout 300s;
proxy_buffers 256 16k;
proxy_buffer_size 128k;
proxy_busy_buffers_size 256k;
proxy_temp_file_write_size 256k;
set $CACHE_KEY_PREFIX "";
include conf.d/includes-optional/set-CACHE_KEY_PREFIX.conf;
proxy_cache_key "$CACHE_KEY_PREFIX$scheme://$host$request_uri";
proxy_ssl_server_name on;
proxy_ssl_name $host;
proxy_ssl_session_reuse off;

include conf.d/includes-optional/cpanel-proxy-vendors/*.conf;
include conf.d/includes-optional/cpanel-proxy-xt.conf;
EOF
fi

echo "========================================================================"
# 2. STOP AND REMOVE ANUBIS DOCKER CONTAINERS
# ========================================================================
echo "Step 2: Stopping and removing Anubis WAF container..."
if [[ -d "/opt/anubis-waf/" ]]; then
    (
        cd /opt/anubis-waf/
        docker compose down --volumes --remove-orphans 2>/dev/null || true
    )
    rm -rf /opt/anubis-waf/
    echo "-> Anubis directory and containers removed successfully."
else
    echo "-> Anubis directory (/opt/anubis-waf/) not found. Skipping."
fi

echo "========================================================================"
# 3. REVERT APACHE PRE_VIRTUALHOST CONFIGURATION
# ========================================================================
echo "Step 3: Removing HTTPS environment variable from Apache..."
APACHE_CONF="/etc/apache2/conf.d/includes/pre_virtualhost_global.conf"

if [[ -f "$APACHE_CONF" ]]; then
    sed -i '/SetEnvIf X-Forwarded-Proto "https" HTTPS=on/d' "$APACHE_CONF"
    echo "-> Successfully removed configuration from ${APACHE_CONF}."
else
    echo "-> ${APACHE_CONF} does not exist. Skipping."
fi

echo "========================================================================"
# 4. REBUILD WEB CONFIGURATIONS
# ========================================================================
echo "Final Step: Rebuilding web configurations..."
/scripts/rebuildhttpdconf
/scripts/ea-nginx config --all
nginx -t
/scripts/restartsrv_httpd

echo "========================================================================"
echo "ANUBIS WAF UNINSTALLATION SUCCESSFUL!"
echo "========================================================================"
