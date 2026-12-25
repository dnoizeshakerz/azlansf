#!/bin/bash
#===============================================================================
# WordPress Cache & Security Plugin Manager (cPanel & DirectAdmin Compatible)
#===============================================================================

set -uo pipefail

# Global Flags
DRY_RUN=0
DISABLE_FORK_BOMB_LIMITS=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run|-d)
            DRY_RUN=1
            shift
            ;;
        --disable-cpanel-limits)
            DISABLE_FORK_BOMB_LIMITS=1
            shift
            ;;
        -h|--help)
            echo "Usage: $(basename "$0") [--dry-run|-d] [--disable-cpanel-limits]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }

if [[ "$(id -u)" -ne 0 ]]; then
    log_error "Root privileges are required to run this script."
    exit 1
fi

LOG_FILE="/var/log/wp-plugin-manager.log"

# Rotate log file if larger than 50MB
if [[ -f "$LOG_FILE" ]] && [[ -n "$(find "$LOG_FILE" -type f -size +50M 2>/dev/null)" ]]; then
    mv "$LOG_FILE" "${LOG_FILE}.old"
fi

exec > >(tee -a "$LOG_FILE") 2>&1

# Only disable cPanel Shell Fork Bomb Protection when explicitly requested and not in dry-run mode
if [[ "$DISABLE_FORK_BOMB_LIMITS" -eq 1 && "$DRY_RUN" -eq 0 && -d "/usr/local/cpanel" ]]; then
    log_warn "Disabling cPanel Shell Fork Bomb Protection as requested..."
    perl -I/usr/local/cpanel -MCpanel::LoginProfile -le 'print [Cpanel::LoginProfile::remove_profile("limits")]->[1];' 2>/dev/null || true
fi

#===============================================================================
# PANEL ENVIRONMENT & ACCOUNT DETECTION
#===============================================================================

get_account_user() {
    local wp_dir="$1"
    local cpuser=""

    # Standard /home*/username layout works for both cPanel & DirectAdmin
    if [[ "$wp_dir" =~ ^/home[^/]*/([^/]+)/ ]]; then
        cpuser="${BASH_REMATCH[1]}"
    fi

    if [[ -n "$cpuser" ]] && id "$cpuser" &>/dev/null; then
        echo "$cpuser"
        return
    fi

    # Fallback to file owner if directory parsing fails
    if [[ -f "$wp_dir/wp-config.php" ]]; then
        cpuser=$(stat -c '%U' "$wp_dir/wp-config.php" 2>/dev/null || true)
    fi

    echo "$cpuser"
}

is_account_suspended() {
    local cpuser="$1"

    # cPanel Suspension Check
    if [[ -d "/var/cpanel/suspended/$cpuser" || -f "/var/cpanel/suspended/$cpuser" ]]; then
        return 0
    fi

    # DirectAdmin Suspension Check
    if [[ -f "/usr/local/directadmin/data/users/$cpuser/user.conf" ]]; then
        if grep -qE "^suspended=yes" "/usr/local/directadmin/data/users/$cpuser/user.conf" 2>/dev/null; then
            return 0
        fi
    fi

    return 1
}

get_user_php() {
    local cpuser="$1"
    local php_bin=""

    local paths=(
        # cPanel EasyApache Paths
        "/opt/cpanel/ea-php84/root/usr/bin/php"
        "/opt/cpanel/ea-php83/root/usr/bin/php"
        "/opt/cpanel/ea-php82/root/usr/bin/php"
        "/opt/cpanel/ea-php81/root/usr/bin/php"
        "/opt/cpanel/ea-php80/root/usr/bin/php"
        "/opt/cpanel/ea-php74/root/usr/bin/php"
        # CloudLinux / PHP Selector Paths
        "/opt/alt/php84/usr/bin/php"
        "/opt/alt/php83/usr/bin/php"
        "/opt/alt/php82/usr/bin/php"
        "/opt/alt/php81/usr/bin/php"
        "/opt/alt/php80/usr/bin/php"
        "/opt/alt/php74/usr/bin/php"
        # DirectAdmin CustomBuild Paths
        "/usr/local/php84/bin/php"
        "/usr/local/php83/bin/php"
        "/usr/local/php82/bin/php"
        "/usr/local/php81/bin/php"
        "/usr/local/php80/bin/php"
        "/usr/local/php74/bin/php"
        # Global Defaults
        "/usr/local/bin/php"
        "/usr/bin/php"
    )

    # Contextual cPanel detection
    if [[ -n "$cpuser" && -f "/var/cpanel/users/$cpuser" ]]; then
        local php_version
        php_version=$(awk -F= '/^PHPVERSION=/{print $2; exit}' "/var/cpanel/users/$cpuser" 2>/dev/null || true)
        php_version="${php_version#ea-php}"
        if [[ -n "$php_version" ]]; then
            local ea_path="/opt/cpanel/ea-php${php_version}/root/usr/bin/php"
            [[ -x "$ea_path" ]] && php_bin="$ea_path"
        fi
    fi

    # Path scanning fallback
    if [[ -z "$php_bin" ]]; then
        local p ver
        for p in "${paths[@]}"; do
            if [[ -x "$p" ]]; then
                ver=$("$p" -r "echo PHP_VERSION;" 2>/dev/null | cut -d'.' -f1,2)
                if [[ -n "$ver" && "${ver//./}" -ge 74 ]] 2>/dev/null; then
                    php_bin="$p"
                    break
                fi
            fi
        done
    fi

    [[ -z "$php_bin" ]] && php_bin=$(command -v php 2>/dev/null || echo "/usr/bin/php")
    echo "$php_bin"
}

#===============================================================================
# LITESPEED CHECK
#===============================================================================

check_lsws() {
    if systemctl is-active --quiet lsws 2>/dev/null || systemctl is-active --quiet openlitespeed 2>/dev/null; then
        return 0
    elif [[ -d "/usr/local/lsws" && -f "/usr/local/lsws/bin/lswsctrl" ]]; then
        return 0
    else
        return 1
    fi
}

#===============================================================================
# FIND WORDPRESS SITES
#===============================================================================

find_wordpress_sites() {
    local -a home_roots=()
    local d
    for d in /home /home[0-9]*; do
        [[ -d "$d" ]] && home_roots+=("$d")
    done

    if [[ "${#home_roots[@]}" -eq 0 ]]; then
        return 0
    fi

    local -a wp_sites=()
    local wp_config
    while IFS= read -r -d '' wp_config; do
        wp_sites+=("$(dirname "$wp_config")")
    done < <(find "${home_roots[@]}" -maxdepth 6 -type f -name "wp-config.php" -print0 2>/dev/null)

    if [[ "${#wp_sites[@]}" -gt 0 ]]; then
        printf '%s\n' "${wp_sites[@]}"
    fi
}

#===============================================================================
# WP-CLI DROPPED ROOT PRIVILEGES CONTROL
#===============================================================================

ensure_wp_cli() {
    if [[ ! -x "/usr/local/bin/wp" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            log_info "[DRY RUN] Would install WP-CLI to /usr/local/bin/wp"
            return 0
        fi
        log_info "Installing WP-CLI..."
        local tmp_wp
        tmp_wp=$(mktemp)
        if curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o "$tmp_wp"; then
            chmod 755 "$tmp_wp"
            mv "$tmp_wp" /usr/local/bin/wp
            log_info "WP-CLI installed successfully."
        else
            rm -f "$tmp_wp"
            log_error "Failed to download WP-CLI."
            return 1
        fi
    fi
    return 0
}

wp_cmd() {
    local wp_dir="$1"
    local php_bin="$2"
    local cpuser="$3"
    shift 3

    if [[ "$cpuser" == "root" ]]; then
        log_error "Refusing to execute WP-CLI as root for ${wp_dir}."
        return 1
    fi

    runuser -u "$cpuser" -- "$php_bin" /usr/local/bin/wp --path="$wp_dir" "$@"
}

#===============================================================================
# PLUGIN DETECTION PATTERNS
#===============================================================================

get_active_plugins() {
    local wp_dir="$1"
    local php_bin="$2"
    local cpuser="$3"
    wp_cmd "$wp_dir" "$php_bin" "$cpuser" plugin list --status=active --field=name 2>/dev/null
}

LSCACHE_PATTERNS="litespeed-cache|LiteSpeed Cache"
SECURITY_PLUGINS="wordfence|sucuri|better-wp-security|all-in-one-wp-security|bulletproof-security|limit-login-attempts-reloaded|loginizer|jetpack|solid-security"

is_lscache_installed() { grep -qiE "$LSCACHE_PATTERNS" <<< "$1"; }
is_security_installed() { grep -qiE "$SECURITY_PLUGINS" <<< "$1"; }
is_other_cache_installed() {
    grep -qiE "wp-super-cache|w3-total-cache|wp-fastest-cache|wp-rocket|comet-cache|hyper-cache|swift-performance|breeze|sg-optimizer|nitropack|flying-press|perfmatters|cache-enabler" <<< "$1" \
        && ! grep -qiE "$LSCACHE_PATTERNS" <<< "$1"
}

#===============================================================================
# DRY RUN ACTION WRAPPERS
#===============================================================================

deactivate_plugin() {
    local wp_dir="$1" php_bin="$2" cpuser="$3" plugin_slug="$4"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would deactivate plugin: $plugin_slug"
        return 0
    fi
    wp_cmd "$wp_dir" "$php_bin" "$cpuser" plugin deactivate "$plugin_slug"
}

delete_plugin() {
    local wp_dir="$1" php_bin="$2" cpuser="$3" plugin_slug="$4"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would completely remove plugin: $plugin_slug"
        return 0
    fi
    wp_cmd "$wp_dir" "$php_bin" "$cpuser" plugin delete "$plugin_slug"
}

install_plugin() {
    local wp_dir="$1" php_bin="$2" cpuser="$3" plugin_slug="$4"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_info "[DRY RUN] Would install and activate plugin: $plugin_slug"
        return 0
    fi
    wp_cmd "$wp_dir" "$php_bin" "$cpuser" plugin install "$plugin_slug" --activate
}

#===============================================================================
# PROCESS INDIVIDUAL WORDPRESS SITE
#===============================================================================

process_site() {
    local wp_dir="$1"

    log_info "========================================"
    log_info "Processing Directory: $wp_dir"

    if [[ ! -f "$wp_dir/wp-config.php" ]]; then
        log_warn "Missing wp-config.php. Skipping."
        return
    fi

    local cpuser
    cpuser=$(get_account_user "$wp_dir")
    log_info "Identified Owner: ${cpuser:-unknown}"

    if [[ -z "$cpuser" || "$cpuser" == "root" ]]; then
        log_error "Could not safely determine non-root owner for ${wp_dir}. Skipping."
        return
    fi

    if is_account_suspended "$cpuser"; then
        log_warn "Account [$cpuser] is currently suspended. Skipping."
        return
    fi

    local php_bin
    php_bin=$(get_user_php "$cpuser")
    log_info "Allocated Environment PHP: $php_bin"

    if ! wp_cmd "$wp_dir" "$php_bin" "$cpuser" core is-installed >/dev/null 2>&1; then
        log_error "WordPress core validation or DB connection failed. Skipping site."
        return
    fi

    local plugins
    plugins=$(get_active_plugins "$wp_dir" "$php_bin" "$cpuser" || true)

    if [[ -z "$plugins" ]]; then
        log_warn "Unable to query active plugins from DB. Falling back to filesystem scan..."
        local plugins_dir="$wp_dir/wp-content/plugins"
        if [[ -d "$plugins_dir" ]]; then
            plugins=$(find "$plugins_dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null || true)
            [[ -n "$plugins" ]] && sed 's/^/  - [Scanned Dir] /' <<< "$plugins"
        fi
    else
        log_info "Active Plugins:"
        sed 's/^/  - /' <<< "$plugins"
    fi

    # --- CACHE ARCHITECTURE OPTIMIZATION ---
    if is_lscache_installed "$plugins"; then
        log_warn "LiteSpeed Cache plugin found."
        if ! check_lsws; then
            log_warn "LiteSpeed Web Server not detected. Migrating to Cache Enabler..."
            deactivate_plugin "$wp_dir" "$php_bin" "$cpuser" "litespeed-cache" || true
            delete_plugin "$wp_dir" "$php_bin" "$cpuser" "litespeed-cache" || true

            if [[ "$DRY_RUN" -eq 0 ]]; then
                rm -rf "$wp_dir/wp-content/litespeed" 2>/dev/null || true
                rm -f "$wp_dir/.htaccess.litespeed" 2>/dev/null || true
            fi

            if install_plugin "$wp_dir" "$php_bin" "$cpuser" "cache-enabler"; then
                log_info "Provisioned Cache Enabler."
            else
                log_error "Failed migrating to Cache Enabler."
            fi
        else
            log_info "LiteSpeed Web Server active. Keeping LiteSpeed Cache."
        fi
    elif is_other_cache_installed "$plugins"; then
        log_info "Alternative caching plugin already active. Skipping."
    else
        log_info "No caching plugin detected."
        if ! check_lsws; then
            log_info "Installing Cache Enabler..."
            install_plugin "$wp_dir" "$php_bin" "$cpuser" "cache-enabler" || true
        else
            log_info "LiteSpeed active. Installing LiteSpeed Cache..."
            install_plugin "$wp_dir" "$php_bin" "$cpuser" "litespeed-cache" || true
        fi
    fi

    # --- PERIMETER SECURITY PLUGIN ---
    if is_security_installed "$plugins"; then
        log_info "Security plugin already active. Skipping."
    else
        log_warn "No brute-force security plugin found. Installing limit-login-attempts-reloaded..."
        if ! install_plugin "$wp_dir" "$php_bin" "$cpuser" "limit-login-attempts-reloaded"; then
            log_warn "Primary security plugin failed. Falling back to loginizer..."
            install_plugin "$wp_dir" "$php_bin" "$cpuser" "loginizer" || true
        fi
    fi

    log_info "Completed tasks for site: $(basename "$wp_dir")"
}

#===============================================================================
# ENTRYPOINT
#===============================================================================

main() {
    log_info "=========================================="
    log_info "WordPress Optimization Manager Initialized"
    log_info "Timestamp: $(date)"
    log_info "Mode: $( [[ "$DRY_RUN" -eq 1 ]] && echo "DRY RUN" || echo "LIVE" )"
    log_info "=========================================="

    ensure_wp_cli || exit 1

    if check_lsws; then
        log_info "Web Server: LiteSpeed (Active)"
    else
        log_warn "Web Server: Apache / Nginx"
    fi

    log_info "Scanning home partitions for WordPress installations..."
    local sites
    sites=$(find_wordpress_sites)

    local site_count=0
    if [[ -n "$sites" ]]; then
        site_count=$(wc -l <<< "$sites")
    fi

    if [[ "$site_count" -eq 0 ]]; then
        log_warn "No WordPress installations found."
        exit 0
    fi

    log_info "Found ${site_count} WordPress installation(s)."

    local site
    while IFS= read -r site; do
        [[ -n "$site" ]] && process_site "$site"
    done <<< "$sites"

    log_info "=========================================="
    log_info "Execution complete. Log saved to: $LOG_FILE"
    log_info "=========================================="
}

main "$@"
