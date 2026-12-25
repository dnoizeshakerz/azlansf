# azlansf

Server administration, WAF/bot protection, and WordPress maintenance scripts for **cPanel/WHM** and **DirectAdmin** environments (Apache, LiteSpeed, OpenLiteSpeed, and `ea-nginx`).

> **Security Notice:** Never hardcode API tokens, admin passwords, or private infrastructure IPs in scripts. All scripts in this repository read credentials and host-specific configuration from environment variables.

---

## Unified 8G Firewall v1.5 (`8g-firewall/`)

All legacy per-panel 8G scripts have been consolidated into a single installer backed by shared, regex-validated rule templates.

```text
8g-firewall/
├── install-8g-firewall.sh       # Unified install / uninstall / status / detect CLI
├── validate-templates.py        # Automated regex & false-positive validator
└── templates/
    ├── apache-setenvif-core.conf
    ├── apache-setenvif-ai-bots.conf
    ├── apache-access-control.conf
    ├── rewrite-8g-core.conf     # Shared across Apache, LiteSpeed, and OLS
    ├── rewrite-ai-bots.conf     # Shared across Apache, LiteSpeed, and OLS
    ├── nginx-8g-maps.conf
    ├── nginx-ai-bots-map.conf
    └── nginx-server-rules.conf
```

### Usage

```bash
# Auto-detect panel and web server, then install 8G + AI bot blocklist
sudo ./8g-firewall/install-8g-firewall.sh install

# Preview planned actions without modifying any files
./8g-firewall/install-8g-firewall.sh install --target cpanel:nginx --dry-run

# Install core 8G rules only (skip AI bot blocklist)
sudo ./8g-firewall/install-8g-firewall.sh install --no-ai-bots

# Force re-install / upgrade rules in place
sudo ./8g-firewall/install-8g-firewall.sh install --force

# Check status or uninstall
sudo ./8g-firewall/install-8g-firewall.sh status
sudo ./8g-firewall/install-8g-firewall.sh uninstall
```

### Supported Targets (`--target`)

| Target | Deployment Location |
|---|---|
| `cpanel:apache` | `/etc/apache2/conf.d/includes/pre_virtualhost_global.conf` |
| `cpanel:litespeed` | `/etc/apache2/conf.d/includes/pre_virtualhost_global.conf` |
| `cpanel:nginx` | `/etc/nginx/conf.d/8g-firewall-*.conf` + `/etc/nginx/conf.d/server-includes/8g-firewall-server.conf` |
| `directadmin:apache` | `<apache_conf_dir>/extra/8g-firewall.conf` (included in `httpd.conf`) |
| `directadmin:litespeed` | `<apache_conf_dir>/extra/8g-firewall.conf` (included in `httpd.conf`) |
| `directadmin:openlitespeed` | `/usr/local/directadmin/data/templates/custom/openlitespeed_vhost.conf.CUSTOM.5.pre` |

### Migration from Legacy Scripts

| Removed Legacy File | Replacement Command |
|---|---|
| `8g_firewall` | `8g-firewall/templates/` (shared rule templates) |
| `8gfirewall_aiblocklist_cpanel` | `sudo ./8g-firewall/install-8g-firewall.sh install --target cpanel:apache` |
| `8gfirewall_aiblocklist_directadmin` | `sudo ./8g-firewall/install-8g-firewall.sh install --target directadmin:apache` |
| `directadmin_8g_aiblocklist_OLS` | `sudo ./8g-firewall/install-8g-firewall.sh install --target directadmin:openlitespeed` |
| `8g_aiblocklist_directadmin_comprehensive` | `sudo ./8g-firewall/install-8g-firewall.sh install` (auto-detects all 6 targets) |

---

## Other Scripts

### WAF, Bot Protection & Firewall

| Script | Purpose | Required / Optional Env Vars |
|---|---|---|
| `anubisinstall.sh` | Deploys Anubis WAF (Docker) behind cPanel `ea-nginx` (backs up `cpanel-proxy.conf`). | Optional: `SERVER_IP` |
| `uninstallanubis.sh` | Removes Anubis WAF containers and restores backed-up `cpanel-proxy.conf`. | — |
| `botstopperinstallscript` | Integrates remote Anubis/BotStopper via Nginx `auth_request` and opens CSF `TCP_OUT`. | Required: `BOTSTOPPER_UPSTREAMS` (`host:port ...`)<br>Optional: `BOTSTOPPER_WHITELIST_IPS`, `BOTSTOPPER_BYPASS_PATHS` |
| `uninstallbotstopperscript` | Removes BotStopper Nginx configs and reloads Nginx. | — |
| `ea_nginx_AI_bot_blocker` | Standalone curated AI bot blocker for cPanel `ea-nginx` (with `nginx -t` rollback). | — |
| `safeline_docker_waf` | Installs Docker CE and Chaitin SafeLine WAF on RHEL-based distros. | — |
| `cpanel_auto_domains_safeline_import` | Exports cPanel main, addon, and subdomains via `whmapi1` and imports them into SafeLine WAF. | Required: `SAFELINE_HOST`, `SAFELINE_TOKEN`<br>Optional: `SAFELINE_PORT`, `SAFELINE_UPSTREAM_PORT`, `SAFELINE_INSECURE` |
| `ipreputation` | Adds HTTPS IP reputation blocklists (Spamhaus DROP, DShield, Bogons, Blocklist.de, etc.) and tunes CSF `ipset`. | Optional: `CSF_DYNDNS_HOSTS`, `CSF_ALLOW_IPS` |

### cPanel & OpenLiteSpeed Utilities

| Script | Purpose | Required / Optional Env Vars |
|---|---|---|
| `cpanelmemcachedauto` | Installs `memcached` and EasyApache `ea-php<ver>-php-memcached` extensions (`./cpanelmemcachedauto 81 82 83`). | — |
| `openlitespeed_cpanel_auto_addon_import` | Maps cPanel userdata `serveralias` domains onto an OpenLiteSpeed listener via WebAdmin API. | Required: `OLS_ADMIN_PASS`<br>Optional: `OLS_ADMIN`, `OLS_ADMIN_USER`, `OLS_LISTENER` |

### WordPress Utilities

| Script | Purpose | Notes |
|---|---|---|
| `pluginmanager.sh` | Audits WordPress sites across `/home*` (cPanel & DirectAdmin), ensures an appropriate cache plugin (LiteSpeed Cache vs Cache Enabler) and login security plugin via WP-CLI as the tenant user. | Supports `--dry-run` / `-d` and `--disable-cpanel-limits`. |
| `wp.sh` | Interactive WordPress downloader and `wp-config.php` generator with fresh WordPress.org salts. | Safe against special characters in database passwords. |
| `serverfreakinstantcache` | Drop-in / MU-plugin PHP page cache for WordPress with gzip support, WooCommerce/CartFlows exclusions, WP-CLI commands, and daily garbage collection. | Copy to `wp-content/mu-plugins/serverfreak-instant-cache.php`. |

---

## Local Validation & CI

Every push and pull request runs automated checks via [`.github/workflows/lint.yml`](.github/workflows/lint.yml):

```bash
# Shell syntax check
for f in 8g-firewall/install-8g-firewall.sh *.sh botstopperinstallscript cpanel_auto_domains_safeline_import cpanelmemcachedauto ea_nginx_AI_bot_blocker ipreputation openlitespeed_cpanel_auto_addon_import safeline_docker_waf uninstallbotstopperscript; do
    bash -n "$f"
done

# Validate 8G Firewall regex templates (syntax + false-positive + attack-sample checks)
python3 8g-firewall/validate-templates.py

# PHP syntax check
php -l serverfreakinstantcache
```
