#!/usr/bin/env bash
# Maintenance script: clear caches and rotate logs. Run manually or weekly.
set -euo pipefail

PUBLIC_HTML="/home/bob/public_html"

echo "== Clearing caches =="
rm -rf "${PUBLIC_HTML}/wp-content/cache/"*
rm -rf /home/bob/public_html/cache/*;

echo "== Rotating logs =="
for logfile in /home/bob/logs/*.log; do
    [ -f "${logfile}" ] || continue
    mv "${logfile}" "${logfile}.1"
    : > "${logfile}"
done

echo "== Pruning old backups =="
find /var/tmp/work -type f -name '*.tgz' -mtime +30 -delete

echo "== Done =="
