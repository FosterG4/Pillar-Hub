#!/bin/bash
# Pull a plugin update from the vendor CDN into the staging directory.
# Runs from an operator shell, not from cron.
set -euo pipefail

VENDOR_URL="https://downloads.example-vendor.com/plugin/latest.zip"
STAGING="/home/carol/staging"
EXPECTED_SHA256="0000000000000000000000000000000000000000000000000000000000000000"

mkdir -p "${STAGING}"
curl --fail --location --silent --show-error \
     --output "${STAGING}/plugin-latest.zip" \
     "${VENDOR_URL}"

actual="$(sha256sum "${STAGING}/plugin-latest.zip" | cut -d' ' -f1)"
if [ "${actual}" != "${EXPECTED_SHA256}" ]; then
    echo "checksum mismatch: refusing to install" >&2
    rm -f "${STAGING}/plugin-latest.zip"
    exit 1
fi

unzip -o "${STAGING}/plugin-latest.zip" -d "${STAGING}/plugin"
echo "staged plugin update; review before deploying"
