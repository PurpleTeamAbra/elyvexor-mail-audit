#!/usr/bin/env sh
set -eu

output="${1:-disposable-domains.txt}"
url="https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf"

tmp="${output}.tmp"
curl -fL --retry 3 --retry-delay 2 "$url" -o "$tmp"
awk 'NF && $0 !~ /^#/ {print tolower($0)}' "$tmp" | sort -u > "$output"
rm -f "$tmp"
echo "Updated $output"
