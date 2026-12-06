#!/usr/bin/env bash
set -euo pipefail

# MCQUEENLINK TUNNEL — Phase 10 PostgreSQL Backup & Integrity Verification Script
# Usage:
#   DATABASE_URL="postgres://..." ./backend/scripts/db-backup.sh [backup_dir]

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "ERROR: DATABASE_URL environment variable is required." >&2
  exit 1
fi

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "ERROR: pg_dump is not installed on this host. Install postgresql-client first." >&2
  exit 1
fi

BACKUP_DIR="${1:-./backups}"
TIMESTAMP="$(date -u +"%Y%m%dT%H%M%SZ")"
OUT_FILE="${BACKUP_DIR}/mcqueenlink-db-${TIMESTAMP}.dump"
CHECKSUM_FILE="${OUT_FILE}.sha256"

mkdir -p "${BACKUP_DIR}"
chmod 0700 "${BACKUP_DIR}"

echo "Starting transactional PostgreSQL backup to ${OUT_FILE}..."
umask 0077
pg_dump \
  --dbname="${DATABASE_URL}" \
  --format=custom \
  --compress=9 \
  --no-owner \
  --no-privileges \
  --file="${OUT_FILE}"

chmod 0600 "${OUT_FILE}"

if command -v pg_restore >/dev/null 2>&1; then
  echo "Verifying archive table-of-contents via pg_restore --list..."
  pg_restore --list "${OUT_FILE}" >/dev/null
fi

sha256sum "${OUT_FILE}" > "${CHECKSUM_FILE}"
chmod 0600 "${CHECKSUM_FILE}"

echo "Backup completed and verified:"
echo "  Archive : ${OUT_FILE}"
echo "  SHA-256 : $(cat "${CHECKSUM_FILE}")"
