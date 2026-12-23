#!/usr/bin/env bash
# Encrypted backup of the relay: database + both server keys, sent to R2.
set -euo pipefail
umask 077
cd /opt/studge
source ./backup.env            # AGE_RECIPIENT, R2_BUCKET, PING_URL
RCLONE_REMOTE="${RCLONE_REMOTE:-r2:$R2_BUCKET}"

ping() { [ -z "${PING_URL:-}" ] || curl -fsS -m 10 --retry 3 -o /dev/null "$PING_URL$1" || true; }
trap 'ping /fail' ERR

stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# VACUUM INTO makes a consistent copy while the relay keeps running.
sqlite3 -cmd '.timeout 10000' data/relay.db "VACUUM INTO '$work/relay.db'"
[ "$(sqlite3 "$work/relay.db" 'PRAGMA integrity_check')" = "ok" ]
cp data/setup.bin secrets/kt-log-key.bin "$work/"

tar -C "$work" -cf - relay.db setup.bin kt-log-key.bin \
  | age -r "$AGE_RECIPIENT" -o "$work/backup.tar.age"
rclone copyto "$work/backup.tar.age" "$RCLONE_REMOTE/relay/$stamp.tar.age"

used=$(df --output=pcent /opt/studge | tail -1 | tr -dc 0-9)
if [ "$used" -ge 70 ]; then
  echo "backup ok, but the disk is ${used}% full" >&2
  ping /fail
  exit 1
fi
ping ""
echo "backup ok: $stamp"
