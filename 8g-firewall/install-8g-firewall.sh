#!/bin/bash
#===============================================================================
# 8G Firewall v1.5 - Unified Deployment Script
# Single entry point replacing the legacy per-panel 8G firewall scripts.
#
# Supported targets:
#   - cpanel:apache
#   - cpanel:litespeed
#   - cpanel:nginx          (cPanel ea-nginx via conf.d + server-includes)
#   - directadmin:apache
#   - directadmin:litespeed (Apache-compatible config)
#   - directadmin:openlitespeed (CUSTOM.5.pre vhost rewrite hook)
#===============================================================================

set -euo pipefail
shopt -s nullglob

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="${SCRIPT_DIR}/templates"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

BACKUP_DIR="/root/8g-firewall-backups"
MARKER_START="# === 8G FIREWALL START ==="
MARKER_END="# === 8G FIREWALL END ==="

# CLI options
ACTION=""
TARGET_OVERRIDE=""
INCLUDE_AI_BOTS=1
FORCE=0
DRY_RUN=0

PANEL=""
WEBSERVER=""

#===============================================================================
# UTILITIES
#===============================================================================

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

check_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        log_error "This script must be run as root."
        exit 1
    fi
}

check_templates() {
    local required=(
        "apache-setenvif-core.conf"
        "apache-setenvif-ai-bots.conf"
        "apache-access-control.conf"
        "rewrite-8g-core.conf"
        "rewrite-ai-bots.conf"
        "nginx-8g-maps.conf"
        "nginx-ai-bots-map.conf"
        "nginx-server-rules.conf"
    )
    local tpl
    for tpl in "${required[@]}"; do
        if [[ ! -f "${TEMPLATE_DIR}/${tpl}" ]]; then
            log_error "Missing template file: ${TEMPLATE_DIR}/${tpl}"
            exit 1
        fi
    done
}

backup_file() {
    local src="$1"
    local label="$2"
    if [[ ! -f "$src" ]]; then
        return 0
    fi
    local dst
    dst="${BACKUP_DIR}/${label}.$(date +%Y%m%d-%H%M%S).bak"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would back up $src -> $dst"
        return 0
    fi
    mkdir -p "$BACKUP_DIR"
    cp -a "$src" "$dst"
    log_ok "Backup saved: $dst"
}

strip_marked_block() {
    local target_file="$1"
    local tmpfile
    tmpfile=$(mktemp)
    awk -v start="$MARKER_START" -v end="$MARKER_END" '
        $0 == start { skipping = 1; next }
        $0 == end   { skipping = 0; next }
        !skipping   { print }
    ' "$target_file" > "$tmpfile"
    mv "$tmpfile" "$target_file"
}

render_apache_block() {
    local target_label="$1"
    echo "$MARKER_START"
    echo "# 8G Firewall v1.5 - ${target_label}"
    echo "# Installed: $(date '+%Y-%m-%d %H:%M:%S')"
    echo ""
    cat "${TEMPLATE_DIR}/apache-setenvif-core.conf"
    if [[ "$INCLUDE_AI_BOTS" -eq 1 ]]; then
        echo ""
        cat "${TEMPLATE_DIR}/apache-setenvif-ai-bots.conf"
    fi
    echo ""
    cat "${TEMPLATE_DIR}/apache-access-control.conf"
    echo ""
    echo "<IfModule mod_rewrite.c>"
    echo "    RewriteEngine On"
    echo "    RewriteOptions InheritDown"
    echo ""
    sed 's/^/    /' "${TEMPLATE_DIR}/rewrite-8g-core.conf"
    if [[ "$INCLUDE_AI_BOTS" -eq 1 ]]; then
        echo ""
        sed 's/^/    /' "${TEMPLATE_DIR}/rewrite-ai-bots.conf"
    fi
    echo "</IfModule>"
    echo "$MARKER_END"
}

render_ols_block() {
    echo "$MARKER_START"
    echo "# 8G Firewall v1.5 - DirectAdmin + OpenLiteSpeed (CUSTOM.5.pre)"
    echo "# Installed: $(date '+%Y-%m-%d %H:%M:%S')"
    echo ""
    cat "${TEMPLATE_DIR}/rewrite-8g-core.conf"
    if [[ "$INCLUDE_AI_BOTS" -eq 1 ]]; then
        echo ""
        cat "${TEMPLATE_DIR}/rewrite-ai-bots.conf"
    fi
    echo "$MARKER_END"
}

#===============================================================================
# DETECTION
#===============================================================================

detect_panel() {
    if [[ -d /usr/local/cpanel && -f /usr/local/cpanel/cpanel ]]; then
        PANEL="cpanel"
    elif [[ -d /usr/local/directadmin && -f /usr/local/directadmin/directadmin ]]; then
        PANEL="directadmin"
    else
        log_error "No supported control panel detected (cPanel or DirectAdmin)."
        log_error "Use --target <panel:webserver> to specify a target explicitly."
        exit 1
    fi
}

detect_webserver() {
    case "$PANEL" in
        cpanel)
            if [[ -f /usr/local/lsws/bin/lshttpd ]] || pgrep -x "litespeed" &>/dev/null; then
                WEBSERVER="litespeed"
            elif rpm -q ea-nginx &>/dev/null && systemctl is-active --quiet nginx 2>/dev/null; then
                WEBSERVER="nginx"
            elif [[ -f /usr/sbin/httpd || -f /usr/local/apache/bin/httpd || -d /etc/apache2/conf.d ]]; then
                WEBSERVER="apache"
            else
                log_error "Could not detect active web server on cPanel."
                exit 1
            fi
            ;;
        directadmin)
            local cb_options="/usr/local/directadmin/custombuild/options.conf"
            if [[ -f "$cb_options" ]]; then
                local ws
                ws=$(awk -F= '/^webserver=/{print $2; exit}' "$cb_options" 2>/dev/null || true)
                case "$ws" in
                    openlitespeed) WEBSERVER="openlitespeed" ;;
                    litespeed)     WEBSERVER="litespeed" ;;
                    nginx)         WEBSERVER="nginx" ;;
                    *)             WEBSERVER="apache" ;;
                esac
            elif [[ -f /usr/local/lsws/bin/lshttpd ]]; then
                WEBSERVER="openlitespeed"
            elif [[ -f /usr/local/apache/bin/httpd || -f /usr/sbin/httpd ]]; then
                WEBSERVER="apache"
            else
                log_error "Could not detect active web server on DirectAdmin."
                exit 1
            fi
            ;;
    esac
}

resolve_target() {
    if [[ -n "$TARGET_OVERRIDE" ]]; then
        if [[ "$TARGET_OVERRIDE" != *:* ]]; then
            log_error "Invalid --target format: '$TARGET_OVERRIDE' (expected panel:webserver)"
            exit 1
        fi
        PANEL="${TARGET_OVERRIDE%%:*}"
        WEBSERVER="${TARGET_OVERRIDE#*:}"
    else
        detect_panel
        detect_webserver
    fi
    log_info "Target environment: ${PANEL}:${WEBSERVER} (AI bots: $( [[ "$INCLUDE_AI_BOTS" -eq 1 ]] && echo "enabled" || echo "disabled" ))"
}

#===============================================================================
# INSTALLERS
#===============================================================================

install_cpanel_apache_or_litespeed() {
    local mode="$1" # apache or litespeed
    local conf_file="/etc/apache2/conf.d/includes/pre_virtualhost_global.conf"
    local label="cPanel + ${mode^}"

    log_info "Installing 8G Firewall for ${label}..."

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would update ${conf_file}, run httpd -t, rebuild httpd.conf, and restart ${mode}."
        return 0
    fi

    mkdir -p "$(dirname "$conf_file")"
    touch "$conf_file"

    if grep -Fq "$MARKER_START" "$conf_file"; then
        if [[ "$FORCE" -ne 1 ]]; then
            log_warn "8G Firewall is already installed in ${conf_file}. Use --force to reinstall."
            return 0
        fi
        log_info "--force set: replacing existing 8G block in ${conf_file}."
    fi

    backup_file "$conf_file" "cpanel-pre_virtualhost_global.conf"
    local pre_backup="${BACKUP_DIR}/.rollback_cpanel_pre_vh.tmp"
    mkdir -p "$BACKUP_DIR"
    cp -a "$conf_file" "$pre_backup"

    strip_marked_block "$conf_file"
    {
        echo ""
        render_apache_block "$label"
    } >> "$conf_file"

    log_info "Validating Apache configuration syntax..."
    local httpd_bin=""
    if command -v httpd &>/dev/null; then
        httpd_bin="httpd"
    elif [[ -x /usr/sbin/httpd ]]; then
        httpd_bin="/usr/sbin/httpd"
    fi

    if [[ -n "$httpd_bin" ]]; then
        if ! "$httpd_bin" -t; then
            log_error "Apache syntax check failed! Restoring ${conf_file}."
            cp -a "$pre_backup" "$conf_file"
            rm -f "$pre_backup"
            exit 1
        fi
        log_ok "Apache syntax test passed."
    fi
    rm -f "$pre_backup"

    if [[ -x /scripts/rebuildhttpdconf ]]; then
        /scripts/rebuildhttpdconf
    fi

    if [[ "$mode" == "litespeed" ]]; then
        if [[ -x /usr/local/lsws/bin/lswsctrl ]]; then
            /usr/local/lsws/bin/lswsctrl restart
        elif systemctl restart lsws 2>/dev/null || service lsws restart 2>/dev/null; then
            true
        else
            log_warn "Could not restart LiteSpeed automatically; please restart it manually."
        fi
    else
        if [[ -x /scripts/restartsrv_httpd ]]; then
            /scripts/restartsrv_httpd
        elif systemctl restart httpd 2>/dev/null || service httpd restart 2>/dev/null; then
            true
        else
            log_warn "Could not restart Apache automatically; please restart it manually."
        fi
    fi

    log_ok "8G Firewall installed for ${label}."
}

install_cpanel_nginx() {
    local maps_file="/etc/nginx/conf.d/8g-firewall-maps.conf"
    local ai_maps_file="/etc/nginx/conf.d/8g-firewall-ai-bots-map.conf"
    local server_dir="/etc/nginx/conf.d/server-includes"
    local server_file="${server_dir}/8g-firewall-server.conf"

    log_info "Installing 8G Firewall for cPanel + ea-nginx..."

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would write ${maps_file}, ${server_file}$([[ "$INCLUDE_AI_BOTS" -eq 1 ]] && echo ", ${ai_maps_file}"), test with nginx -t, and rebuild ea-nginx."
        return 0
    fi

    if [[ -f "$maps_file" && "$FORCE" -ne 1 ]]; then
        log_warn "8G Firewall Nginx maps already exist at ${maps_file}. Use --force to overwrite."
        return 0
    fi

    mkdir -p /etc/nginx/conf.d "$server_dir"
    backup_file "$maps_file" "nginx-8g-firewall-maps.conf"
    backup_file "$ai_maps_file" "nginx-8g-firewall-ai-bots-map.conf"
    backup_file "$server_file" "nginx-8g-firewall-server.conf"

    cp "${TEMPLATE_DIR}/nginx-8g-maps.conf" "$maps_file"
    if [[ "$INCLUDE_AI_BOTS" -eq 1 ]]; then
        cp "${TEMPLATE_DIR}/nginx-ai-bots-map.conf" "$ai_maps_file"
    else
        rm -f "$ai_maps_file"
    fi

    {
        cat "${TEMPLATE_DIR}/nginx-server-rules.conf"
        if [[ "$INCLUDE_AI_BOTS" -eq 1 ]]; then
            echo ""
            echo "if (\$g8_ai_bot) { return 403; }"
        fi
    } > "$server_file"

    log_info "Testing Nginx configuration..."
    if ! nginx -t; then
        log_error "Nginx syntax test failed! Rolling back newly written 8G configs."
        rm -f "$maps_file" "$ai_maps_file" "$server_file"
        exit 1
    fi
    log_ok "Nginx syntax test passed."

    if [[ -x /usr/local/cpanel/scripts/ea-nginx ]]; then
        /usr/local/cpanel/scripts/ea-nginx config --all
    elif [[ -x /scripts/ea-nginx ]]; then
        /scripts/ea-nginx config --all
    elif [[ -x /scripts/restartsrv_nginx ]]; then
        /scripts/restartsrv_nginx
    else
        systemctl reload nginx
    fi

    log_ok "8G Firewall installed for cPanel + ea-nginx."
}

detect_da_apache_paths() {
    if [[ -x /usr/local/apache/bin/httpd && -f /usr/local/apache/conf/httpd.conf ]]; then
        DA_APACHE_BIN="/usr/local/apache/bin/httpd"
        DA_APACHE_CONF="/usr/local/apache/conf/httpd.conf"
        DA_CUSTOM_CONF="/usr/local/apache/conf/extra/8g-firewall.conf"
    elif [[ -x /usr/sbin/httpd && -f /etc/httpd/conf/httpd.conf ]]; then
        DA_APACHE_BIN="/usr/sbin/httpd"
        DA_APACHE_CONF="/etc/httpd/conf/httpd.conf"
        DA_CUSTOM_CONF="/etc/httpd/conf/extra/8g-firewall.conf"
    elif [[ -x /usr/local/apache2/bin/httpd && -f /usr/local/apache2/conf/httpd.conf ]]; then
        DA_APACHE_BIN="/usr/local/apache2/bin/httpd"
        DA_APACHE_CONF="/usr/local/apache2/conf/httpd.conf"
        DA_CUSTOM_CONF="/usr/local/apache2/conf/extra/8g-firewall.conf"
    else
        log_error "DirectAdmin Apache binary/configuration not found."
        exit 1
    fi
}

install_da_apache() {
    local label="DirectAdmin + ${WEBSERVER^}"
    log_info "Installing 8G Firewall for ${label}..."

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would write 8g-firewall.conf into DirectAdmin Apache extra dir, add Include to httpd.conf, run httpd -t, rebuild configs, and restart ${WEBSERVER}."
        return 0
    fi

    detect_da_apache_paths

    if [[ -f "$DA_CUSTOM_CONF" && "$FORCE" -ne 1 ]]; then
        log_warn "8G Firewall config already exists at ${DA_CUSTOM_CONF}. Use --force to overwrite."
        return 0
    fi

    mkdir -p "$(dirname "$DA_CUSTOM_CONF")"
    backup_file "$DA_APACHE_CONF" "da-httpd.conf"
    backup_file "$DA_CUSTOM_CONF" "da-8g-firewall.conf"

    render_apache_block "$label" > "$DA_CUSTOM_CONF"

    local added_include=0
    if ! grep -Fq "$DA_CUSTOM_CONF" "$DA_APACHE_CONF"; then
        {
            echo ""
            echo "# 8G Firewall Global Include"
            echo "Include ${DA_CUSTOM_CONF}"
        } >> "$DA_APACHE_CONF"
        added_include=1
        log_ok "Added Include to ${DA_APACHE_CONF}."
    fi

    log_info "Validating Apache configuration..."
    if ! "$DA_APACHE_BIN" -t; then
        log_error "Apache syntax check failed! Rolling back."
        rm -f "$DA_CUSTOM_CONF"
        if [[ "$added_include" -eq 1 ]]; then
            sed -i "\|${DA_CUSTOM_CONF}|d" "$DA_APACHE_CONF"
        fi
        exit 1
    fi
    log_ok "Apache syntax test passed."

    if [[ -x /usr/local/directadmin/custombuild/build ]]; then
        (cd /usr/local/directadmin/custombuild && ./build rewrite_confs)
    fi

    if [[ "$WEBSERVER" == "litespeed" && -x /usr/local/lsws/bin/lswsctrl ]]; then
        /usr/local/lsws/bin/lswsctrl restart
    elif systemctl restart httpd 2>/dev/null || systemctl restart apache2 2>/dev/null; then
        true
    elif service httpd restart 2>/dev/null || service apache2 restart 2>/dev/null; then
        true
    else
        log_warn "Could not restart web server automatically; please restart it manually."
    fi

    log_ok "8G Firewall installed for ${label}."
}

install_da_ols() {
    local da_templates="/usr/local/directadmin/data/templates"
    local da_custom="${da_templates}/custom"
    local custom_file="${da_custom}/openlitespeed_vhost.conf.CUSTOM.5.pre"

    log_info "Installing 8G Firewall for DirectAdmin + OpenLiteSpeed..."

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would write ${custom_file}, run ./build rewrite_confs, and restart OpenLiteSpeed."
        return 0
    fi

    if [[ ! -f "${da_templates}/openlitespeed_vhost.conf" ]]; then
        log_error "DirectAdmin OpenLiteSpeed template not found in ${da_templates}."
        exit 1
    fi

    if [[ -f "$custom_file" && "$FORCE" -ne 1 ]]; then
        log_warn "Custom template already exists at ${custom_file}. Use --force to overwrite."
        return 0
    fi

    mkdir -p "$da_custom"
    backup_file "$custom_file" "da-ols-custom5.pre"

    render_ols_block > "$custom_file"
    if id -u diradmin &>/dev/null; then
        chown diradmin:diradmin "$custom_file"
    fi
    chmod 644 "$custom_file"
    log_ok "Wrote ${custom_file}."

    if [[ -x /usr/local/directadmin/custombuild/build ]]; then
        (cd /usr/local/directadmin/custombuild && ./build rewrite_confs)
    fi

    if [[ -x /usr/local/lsws/bin/lswsctrl ]]; then
        /usr/local/lsws/bin/lswsctrl restart
    elif systemctl restart lshttpd 2>/dev/null || systemctl restart lsws 2>/dev/null; then
        true
    else
        log_warn "Could not restart OpenLiteSpeed automatically; please restart it manually."
    fi

    log_ok "8G Firewall installed for DirectAdmin + OpenLiteSpeed."
}

#===============================================================================
# UNINSTALL & STATUS
#===============================================================================

uninstall_all() {
    log_info "Uninstalling 8G Firewall..."

    # 1. cPanel Apache / LiteSpeed
    local cpanel_conf="/etc/apache2/conf.d/includes/pre_virtualhost_global.conf"
    if [[ -f "$cpanel_conf" ]] && grep -Fq "$MARKER_START" "$cpanel_conf"; then
        backup_file "$cpanel_conf" "uninstall-cpanel-pre_virtualhost_global.conf"
        if [[ "$DRY_RUN" -eq 0 ]]; then
            strip_marked_block "$cpanel_conf"
            [[ -x /scripts/rebuildhttpdconf ]] && /scripts/rebuildhttpdconf
            if [[ "$WEBSERVER" == "litespeed" ]]; then
                /usr/local/lsws/bin/lswsctrl restart 2>/dev/null || service lsws restart 2>/dev/null || true
            else
                /scripts/restartsrv_httpd 2>/dev/null || true
            fi
        fi
        log_ok "Removed 8G block from ${cpanel_conf}."
    fi

    # 2. DirectAdmin Apache / LiteSpeed
    local da_conf da_custom
    for da_conf in /usr/local/apache/conf/httpd.conf /etc/httpd/conf/httpd.conf /usr/local/apache2/conf/httpd.conf; do
        da_custom="$(dirname "$da_conf")/extra/8g-firewall.conf"
        if [[ -f "$da_custom" ]] || { [[ -f "$da_conf" ]] && grep -Fq "8g-firewall.conf" "$da_conf"; }; then
            backup_file "$da_conf" "uninstall-da-httpd.conf"
            if [[ "$DRY_RUN" -eq 0 ]]; then
                [[ -f "$da_conf" ]] && sed -i '/8g-firewall\.conf/d' "$da_conf"
                rm -f "$da_custom"
                if [[ -x /usr/local/directadmin/custombuild/build ]]; then
                    (cd /usr/local/directadmin/custombuild && ./build rewrite_confs) || true
                fi
                systemctl restart httpd 2>/dev/null || systemctl restart apache2 2>/dev/null || true
            fi
            log_ok "Removed DirectAdmin Apache 8G config (${da_custom})."
        fi
    done

    # 3. DirectAdmin OLS
    local da_ols="/usr/local/directadmin/data/templates/custom/openlitespeed_vhost.conf.CUSTOM.5.pre"
    if [[ -f "$da_ols" ]]; then
        backup_file "$da_ols" "uninstall-da-ols-custom5.pre"
        if [[ "$DRY_RUN" -eq 0 ]]; then
            rm -f "$da_ols"
            if [[ -x /usr/local/directadmin/custombuild/build ]]; then
                (cd /usr/local/directadmin/custombuild && ./build rewrite_confs) || true
            fi
            /usr/local/lsws/bin/lswsctrl restart 2>/dev/null || true
        fi
        log_ok "Removed DirectAdmin OLS template (${da_ols})."
    fi

    # 4. cPanel ea-nginx (current server-includes + legacy paths)
    local nginx_changed=0
    local nf
    for nf in \
        /etc/nginx/conf.d/8g-firewall-maps.conf \
        /etc/nginx/conf.d/8g-firewall-ai-bots-map.conf \
        /etc/nginx/conf.d/server-includes/8g-firewall-server.conf \
        /etc/nginx/conf.d/8g-firewall-server.conf; do
        if [[ -f "$nf" ]]; then
            nginx_changed=1
            if [[ "$DRY_RUN" -eq 0 ]]; then
                rm -f "$nf"
            fi
            log_ok "Removed ${nf}."
        fi
    done

    # Clean up any legacy includes written by earlier script versions
    local tmpl
    for tmpl in \
        /var/cpanel/templates/nginx/*.tmpl \
        /var/cpanel/templates/nginx/vhost/*.tmpl \
        /var/cpanel/templates/nginx/vhost.local/*.tmpl \
        /etc/nginx/conf.d/users/*.conf; do
        if [[ -f "$tmpl" ]] && grep -Fq "8g-firewall-server.conf" "$tmpl"; then
            nginx_changed=1
            if [[ "$DRY_RUN" -eq 0 ]]; then
                sed -i '/8g-firewall-server\.conf/d' "$tmpl"
            fi
            log_ok "Cleaned legacy include from ${tmpl}."
        fi
    done

    if [[ "$nginx_changed" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
        if nginx -t 2>/dev/null; then
            /usr/local/cpanel/scripts/ea-nginx config --all 2>/dev/null \
                || /scripts/restartsrv_nginx 2>/dev/null \
                || systemctl reload nginx 2>/dev/null || true
        fi
    fi

    log_ok "8G Firewall uninstallation complete."
}

show_status() {
    echo -e "${BLUE}=== 8G Firewall Status ===${NC}"
    echo "Panel:      ${PANEL:-unknown}"
    echo "Web Server: ${WEBSERVER:-unknown}"
    echo ""

    local found=0
    if [[ -f /etc/apache2/conf.d/includes/pre_virtualhost_global.conf ]] \
        && grep -Fq "$MARKER_START" /etc/apache2/conf.d/includes/pre_virtualhost_global.conf; then
        log_ok "[INSTALLED] cPanel Apache/LiteSpeed (/etc/apache2/conf.d/includes/pre_virtualhost_global.conf)"
        found=1
    fi

    local da_custom
    for da_custom in /usr/local/apache/conf/extra/8g-firewall.conf /etc/httpd/conf/extra/8g-firewall.conf /usr/local/apache2/conf/extra/8g-firewall.conf; do
        if [[ -f "$da_custom" ]]; then
            log_ok "[INSTALLED] DirectAdmin Apache (${da_custom})"
            found=1
        fi
    done

    if [[ -f /usr/local/directadmin/data/templates/custom/openlitespeed_vhost.conf.CUSTOM.5.pre ]]; then
        log_ok "[INSTALLED] DirectAdmin OpenLiteSpeed (CUSTOM.5.pre)"
        found=1
    fi

    if [[ -f /etc/nginx/conf.d/8g-firewall-maps.conf ]]; then
        log_ok "[INSTALLED] cPanel ea-nginx (/etc/nginx/conf.d/8g-firewall-maps.conf)"
        found=1
    fi

    if [[ "$found" -eq 0 ]]; then
        echo -e "${RED}[NOT INSTALLED]${NC}"
    fi
}

#===============================================================================
# CLI ARGUMENT PARSING
#===============================================================================

usage() {
    cat <<EOF
Usage: $(basename "$0") [install|uninstall|status|detect] [OPTIONS]

Commands:
  install       Deploy 8G Firewall v1.5 rules (default)
  uninstall     Remove 8G Firewall rules and reload web server
  status        Show installed 8G Firewall components
  detect        Print detected control panel and web server

Options:
  --target <panel:webserver>
                Override auto-detection. Valid values:
                  cpanel:apache, cpanel:litespeed, cpanel:nginx,
                  directadmin:apache, directadmin:litespeed,
                  directadmin:openlitespeed
  --no-ai-bots  Install core 8G Firewall rules without the AI bot blocklist
  --force       Overwrite/replace an existing 8G Firewall installation
  --dry-run     Show planned actions without modifying any files
  -h, --help    Show this help message
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            install|uninstall|status|detect)
                ACTION="$1"
                shift
                ;;
            --target)
                [[ $# -lt 2 ]] && { log_error "--target requires an argument."; exit 1; }
                TARGET_OVERRIDE="$2"
                shift 2
                ;;
            --no-ai-bots)
                INCLUDE_AI_BOTS=0
                shift
                ;;
            --force)
                FORCE=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown argument: $1"
                usage
                exit 1
                ;;
        esac
    done

    ACTION="${ACTION:-install}"
}

main() {
    parse_args "$@"

    if [[ "$DRY_RUN" -eq 0 && "$ACTION" != "detect" ]]; then
        check_root
    fi

    case "$ACTION" in
        detect)
            resolve_target
            ;;
        install)
            check_templates
            resolve_target
            case "${PANEL}:${WEBSERVER}" in
                cpanel:apache)             install_cpanel_apache_or_litespeed "apache" ;;
                cpanel:litespeed)          install_cpanel_apache_or_litespeed "litespeed" ;;
                cpanel:nginx)              install_cpanel_nginx ;;
                directadmin:apache)        install_da_apache ;;
                directadmin:litespeed)     install_da_apache ;;
                directadmin:openlitespeed) install_da_ols ;;
                *)
                    log_error "Unsupported target combination: ${PANEL}:${WEBSERVER}"
                    exit 1
                    ;;
            esac
            echo ""
            log_ok "Deployment complete. Test with:"
            echo "  curl -I 'http://yourdomain.com/?cmd=shell'  # Expect 403 Forbidden"
            ;;
        uninstall)
            resolve_target
            uninstall_all
            ;;
        status)
            resolve_target
            show_status
            ;;
    esac
}

main "$@"
