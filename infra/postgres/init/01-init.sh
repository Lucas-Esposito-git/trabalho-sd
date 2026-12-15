#!/bin/sh
# Inicializacao do PostgreSQL (executado uma unica vez, na criacao do volume).
# Cada servico tem seu PROPRIO banco e usuario com privilegios minimos:
#   identity_db    -> identity_app    (SELECT, INSERT em users)
#   marketplace_db -> marketplace_app (CRUD restrito as tabelas de negocio)
#   audit_db       -> audit_app       (somente SELECT e INSERT: trilha append-only)
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<EOSQL
CREATE ROLE identity_app    LOGIN PASSWORD '${IDENTITY_DB_PASSWORD}';
CREATE ROLE marketplace_app LOGIN PASSWORD '${MARKETPLACE_DB_PASSWORD}';
CREATE ROLE audit_app       LOGIN PASSWORD '${AUDIT_DB_PASSWORD}';
CREATE DATABASE identity_db;
CREATE DATABASE marketplace_db;
CREATE DATABASE audit_db;
REVOKE CONNECT ON DATABASE identity_db    FROM PUBLIC;
REVOKE CONNECT ON DATABASE marketplace_db FROM PUBLIC;
REVOKE CONNECT ON DATABASE audit_db       FROM PUBLIC;
GRANT CONNECT ON DATABASE identity_db    TO identity_app;
GRANT CONNECT ON DATABASE marketplace_db TO marketplace_app;
GRANT CONNECT ON DATABASE audit_db       TO audit_app;
EOSQL

DIR="/docker-entrypoint-initdb.d/sql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname identity_db    -f "$DIR/identity.sql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname marketplace_db -f "$DIR/marketplace.sql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname audit_db       -f "$DIR/audit.sql"
echo "[postgres] bancos identity_db, marketplace_db e audit_db inicializados"
