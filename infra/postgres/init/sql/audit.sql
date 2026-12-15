-- audit_db: trilha de auditoria append-only com encadeamento de hashes
CREATE TABLE audit_events (
    sequence         BIGINT       PRIMARY KEY,           -- ordem total (atribuida sob advisory lock)
    event_id         UUID         NOT NULL UNIQUE,       -- idempotencia (reenvio da outbox)
    event_type       VARCHAR(32)  NOT NULL,
    outcome          VARCHAR(16)  NOT NULL,
    subject          VARCHAR(128) NOT NULL,
    role             VARCHAR(16)  NOT NULL,
    tenant_id        VARCHAR(64)  NOT NULL,
    operation        VARCHAR(200) NOT NULL,
    resource         VARCHAR(200) NOT NULL,
    status_code      VARCHAR(32)  NOT NULL,
    source_ip        VARCHAR(128) NOT NULL,
    source_node      VARCHAR(128) NOT NULL,
    request_id       VARCHAR(128) NOT NULL,
    service          VARCHAR(64)  NOT NULL,
    lamport_ts       BIGINT       NOT NULL,              -- relogio logico do emissor
    audit_lamport_ts BIGINT       NOT NULL,              -- relogio logico do audit-service
    physical_ts      TIMESTAMPTZ  NOT NULL,              -- relogio fisico do emissor
    received_at_ms   BIGINT       NOT NULL,              -- relogio fisico do audit-service
    emitter_cn       VARCHAR(128) NOT NULL,              -- identidade mTLS de quem gravou
    payload          BYTEA        NOT NULL,              -- AuditEvent serializado (Protocol Buffers)
    prev_hash        CHAR(64)     NOT NULL,
    hash             CHAR(64)     NOT NULL UNIQUE
);
CREATE INDEX idx_audit_subject ON audit_events (subject);
CREATE INDEX idx_audit_tenant  ON audit_events (tenant_id);
CREATE INDEX idx_audit_type    ON audit_events (event_type, outcome);

-- Imutabilidade: qualquer UPDATE, DELETE ou TRUNCATE e rejeitado, inclusive pelo dono da tabela.
CREATE FUNCTION audit_block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'trilha de auditoria e append-only: operacao % bloqueada', TG_OP;
END;
$$;

CREATE TRIGGER audit_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_block_mutation();

CREATE TRIGGER audit_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_block_mutation();

-- o usuario da aplicacao so insere e le
GRANT USAGE ON SCHEMA public TO audit_app;
GRANT SELECT, INSERT ON audit_events TO audit_app;
