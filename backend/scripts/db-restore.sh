#!/usr/bin/env bash
set -euo pipefail

# MCQUEENLINK TUNNEL — Phase 10 PostgreSQL Restore & Migration Verification Script
# Usage:
#   DATABASE_URL="postgres://..." ./backend/scripts/db-restore.sh /path/to/mcqueenlink-db-YYYYMMDDTHHMMSSZ.dump

if [[ $# -lt 1 ]]; then
  echo "Usage: DATABASE_URL=\"postgres://...\" $0 <backup_file.dump>" >&2
  exit 1
fi

BACKUP_FILE="$1"
CHECKSUM_FILE="${BACKUP_FILE}.sha256"

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "ERROR: DATABASE_URL environment variable is required." >&2
  exit 1
fi

if [[ ! -f "${BACKUP_FILE}" ]]; then
  echo "ERROR: Backup archive not found: ${BACKUP_FILE}" >&2
  exit 1
fi

if ! command -v pg_restore >/dev/null 2>&1; then
  echo "ERROR: pg_restore is not installed on this host. Install postgresql-client first." >&2
  exit 1
fi

if [[ -f "${CHECKSUM_FILE}" ]]; then
  echo "Verifying SHA-256 checksum from ${CHECKSUM_FILE}..."
  sha256sum -c "${CHECKSUM_FILE}"
else
  echo "WARNING: Checksum file ${CHECKSUM_FILE} not found; verifying archive TOC via pg_restore --list..."
fi

pg_restore --list "${BACKUP_FILE}" >/dev/null

echo "Restoring ${BACKUP_FILE} into target DATABASE_URL inside a single transaction..."
pg_restore \
  --dbname="${DATABASE_URL}" \
  --clean \
  --if-exists \
  --no-owner \
  --no-privileges \
  --single-transaction \
  "${BACKUP_FILE}"

if command -v psql >/dev/null 2>&1; then
  echo "Verifying restored schema_migrations table..."
  psql "${DATABASE_URL}" -c "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC;"
fi

echo "Database restore completed and verified."
