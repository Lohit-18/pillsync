#!/bin/sh
# Runs once as the postgres superuser on first container start.
# pillsync_owner : owns schema, runs migrations + seed (never used by the API)
# pillsync_app   : API runtime role — NOBYPASSRLS, cannot UPDATE/DELETE audit_logs
# pillsync_maint : background worker / erasure jobs — BYPASSRLS, still cannot alter audit_logs
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname pillsync <<SQL
CREATE ROLE pillsync_owner LOGIN PASSWORD '${PILLSYNC_OWNER_PASSWORD}';
CREATE ROLE pillsync_app   LOGIN PASSWORD '${PILLSYNC_APP_PASSWORD}'   NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE pillsync_maint LOGIN PASSWORD '${PILLSYNC_MAINT_PASSWORD}' BYPASSRLS   NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER DATABASE pillsync OWNER TO pillsync_owner;
GRANT ALL ON SCHEMA public TO pillsync_owner;
ALTER SCHEMA public OWNER TO pillsync_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO pillsync_app, pillsync_maint;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
SQL
