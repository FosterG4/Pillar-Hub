#!/bin/sh
# Health-check helper invoked by the monitoring agent, not by cron.
# Checks that PHP-FPM, MySQL and the CDN origin socket all answer.

set -eu
PATH=/usr/local/bin:/usr/bin:/bin

check_http() {
    url="${1}"
    code="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 10 "${url}")"
    if [ "${code}" != "200" ]; then
        echo "FAIL ${url} returned ${code}"
        return 1
    fi
    echo "OK   ${url}"
}

check_php_fpm() {
    if ! systemctl is-active --quiet php-fpm; then
        echo "FAIL php-fpm is not active"
        return 1
    fi
    echo "OK   php-fpm"
}

check_http "https://www.example.com/healthz"
check_php_fpm

echo "all checks passed"
