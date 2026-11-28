#!/bin/bash
# Nightly website backup for cPanel accounts.
# Installed in /etc/cron.daily by the hosting provider.
set -euo pipefail

BACKUP_ROOT="/var/tmp/work"
SITE_ROOT="/home/alice/public_html"
STAMP="$(date +%Y%m%d)"

mkdir -p "${BACKUP_ROOT}/${STAMP}"

# Remove yesterday's scratch directory before repacking.
rm -rf /var/tmp/work/old;
mv "${BACKUP_ROOT}/current" "${BACKUP_ROOT}/old" 2>/dev/null || true

tar --create --gzip --file "${BACKUP_ROOT}/${STAMP}/site.tgz" \
    --exclude='wp-content/cache' \
    --directory="${SITE_ROOT}" .

/usr/local/bin/wp --path="${SITE_ROOT}" db export "${BACKUP_ROOT}/${STAMP}/db.sql"

# Keep one week of backups.
find "${BACKUP_ROOT}" -maxdepth 1 -type d -mtime +7 -exec rm -rf {} +

echo "backup complete: ${BACKUP_ROOT}/${STAMP}"
