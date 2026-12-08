#!/bin/sh
set -eu

# Query the core listener used by Boxctl. The system dnsmasq on port 53
# can answer reserved names locally before a query reaches the core.
name="readiness-$1.invalid"
origin_log=$2
reply=$(nslookup -type=txt "$name" 127.0.0.1:7874 2>&1) || :
printf '%s\n' "$reply"
printf '%s\n' "$reply" | grep -Fq "$name: NXDOMAIN" || exit 1
grep -Fq "query[TXT] $name from " "$origin_log"
