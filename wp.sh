#!/bin/bash
# Interactive WordPress installer script.

set -euo pipefail

echo "============================================"
echo "WordPress Install Script"
echo "============================================"

read -r -p "Database Name: " dbname
read -r -p "Database User: " dbuser
read -r -s -p "Database Password: " dbpass
echo ""
read -r -p "Run install in $(pwd)? (y/N): " run

if [[ ! "$run" =~ ^[Yy]$ ]]; then
    echo "Installation cancelled."
    exit 0
fi

echo "============================================"
echo "Berdoalah kepada tuhan"
echo "============================================"

TMP_ARCHIVE=$(mktemp --suffix=.tar.gz)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_ARCHIVE" "$TMP_DIR"' EXIT

# Download and extract WordPress
curl -fsSL https://wordpress.org/latest.tar.gz -o "$TMP_ARCHIVE"
tar -zxf "$TMP_ARCHIVE" -C "$TMP_DIR"
cp -rf "${TMP_DIR}/wordpress/." .

# Create wp-config.php safely without exposing special characters to regex/code injection
cp wp-config-sample.php wp-config.php
DBNAME="$dbname" DBUSER="$dbuser" DBPASS="$dbpass" perl -pi -e '
    s/database_name_here/\Q$ENV{DBNAME}\E/g;
    s/username_here/\Q$ENV{DBUSER}\E/g;
    s/password_here/\Q$ENV{DBPASS}\E/g;
' wp-config.php

# Replace default placeholder salts with unique keys from WordPress.org API
if SALTS=$(curl -fsSL https://api.wordpress.org/secret-key/1.1/salt/ 2>/dev/null) && [[ -n "$SALTS" ]]; then
    WP_SALTS="$SALTS" perl -0777 -pi -e '
        s{define\(\s*\x27AUTH_KEY\x27.*?define\(\s*\x27NONCE_SALT\x27[^\n]*\);}{$ENV{WP_SALTS}}s
    ' wp-config.php
else
    echo "Warning: Could not fetch fresh WordPress salts. Update wp-config.php keys manually." >&2
fi

chmod 640 wp-config.php

echo "========================="
echo "Installation is complete."
echo "========================="
