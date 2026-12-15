-- identity_db: credenciais dos usuarios (senha somente como hash BCrypt)
CREATE TABLE users (
    id            VARCHAR(64)  PRIMARY KEY,
    username      VARCHAR(64)  NOT NULL UNIQUE,
    password_hash VARCHAR(100) NOT NULL,
    role          VARCHAR(16)  NOT NULL CHECK (role IN ('ADMIN', 'MERCHANT', 'COURIER')),
    tenant_id     VARCHAR(64),
    active        BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT merchant_requires_tenant CHECK (role <> 'MERCHANT' OR tenant_id IS NOT NULL)
);

GRANT USAGE ON SCHEMA public TO identity_app;
GRANT SELECT, INSERT ON users TO identity_app;
