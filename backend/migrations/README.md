# MCQUEENLINK TUNNEL — PostgreSQL Migrations & Rollback Guide

Migrations live in `backend/migrations/` using zero-padded version numbers:

- `001_initial_schema.up.sql` — Creates `users`, `organizations`, `memberships`, `connectors`, `tunnels`, `routes`, `domains`, `api_tokens`, `audit_events`, and `structured_logs` with primary keys, foreign keys, unique constraints, tenant indexes, and timestamps.
- `001_initial_schema.down.sql` — Reverts migration `001` cleanly in reverse foreign-key order.

Applied versions are recorded transactionally inside `schema_migrations`.

## Applying Migrations (Debian Linux)

```bash
cd backend
export DATABASE_URL="postgres://mcqueenlink:CHANGE_ME@127.0.0.1:5432/mcqueenlink?sslmode=disable"
go run ./cmd/server -migrate-up
```

Or inside Docker Compose:

```bash
docker compose run --rm backend /usr/local/bin/mcqueenlink-server -migrate-up
```

## Rolling Back Migrations

Revert the latest migration step (`-migrate-down=1`) or specify N steps:

```bash
cd backend
go run ./cmd/server -migrate-down=1
```

Docker Compose rollback:

```bash
docker compose run --rm backend /usr/local/bin/mcqueenlink-server -migrate-down=1
```

> **Production Safety**: Always take a `pg_dump` backup before running down-migrations on any database containing real operational data.
