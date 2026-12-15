-- marketplace_db: dados de negocio multi-tenant (merchant_id = tenant)
CREATE TABLE merchants (
    merchant_id VARCHAR(64)  PRIMARY KEY,
    name        VARCHAR(120) NOT NULL
);

CREATE TABLE products (
    product_id  VARCHAR(64)  PRIMARY KEY,
    merchant_id VARCHAR(64)  NOT NULL REFERENCES merchants (merchant_id),
    name        VARCHAR(120) NOT NULL,
    price_cents BIGINT       NOT NULL CHECK (price_cents > 0),
    version     BIGINT       NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_products_merchant ON products (merchant_id);

CREATE TABLE orders (
    order_id      VARCHAR(64)  PRIMARY KEY,
    merchant_id   VARCHAR(64)  NOT NULL REFERENCES merchants (merchant_id),
    courier_id    VARCHAR(64),
    customer_name VARCHAR(120) NOT NULL,
    total_cents   BIGINT       NOT NULL,
    status        VARCHAR(24)  NOT NULL,
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_orders_merchant ON orders (merchant_id);
CREATE INDEX idx_orders_courier ON orders (courier_id);

CREATE TABLE payouts (
    payout_id   VARCHAR(64) PRIMARY KEY,
    merchant_id VARCHAR(64) NOT NULL REFERENCES merchants (merchant_id),
    period      VARCHAR(7)  NOT NULL,
    gross_cents BIGINT      NOT NULL,
    fee_cents   BIGINT      NOT NULL,
    net_cents   BIGINT      NOT NULL,
    status      VARCHAR(16) NOT NULL
);
CREATE INDEX idx_payouts_merchant ON payouts (merchant_id);

-- historicos de negocio (a trilha de SEGURANCA fica no audit-service)
CREATE TABLE price_history (
    id              BIGSERIAL PRIMARY KEY,
    product_id      VARCHAR(64) NOT NULL,
    old_price_cents BIGINT      NOT NULL,
    new_price_cents BIGINT      NOT NULL,
    changed_by      VARCHAR(64) NOT NULL,
    reason          TEXT,
    request_id      VARCHAR(128),
    changed_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE order_status_history (
    id          BIGSERIAL PRIMARY KEY,
    order_id    VARCHAR(64) NOT NULL,
    from_status VARCHAR(24) NOT NULL,
    to_status   VARCHAR(24) NOT NULL,
    changed_by  VARCHAR(64) NOT NULL,
    reason      TEXT,
    request_id  VARCHAR(128),
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- privilegios minimos: sem DELETE em nenhuma tabela; historicos apenas INSERT/SELECT
GRANT USAGE ON SCHEMA public TO marketplace_app;
GRANT SELECT ON merchants, payouts TO marketplace_app;
GRANT SELECT, UPDATE ON products, orders TO marketplace_app;
GRANT SELECT, INSERT ON price_history, order_status_history TO marketplace_app;
GRANT USAGE ON SEQUENCE price_history_id_seq, order_status_history_id_seq TO marketplace_app;

-- Dados de demonstracao
INSERT INTO merchants (merchant_id, name) VALUES
    ('loja-alfa', 'Loja Alfa Eletronicos'),
    ('loja-beta', 'Loja Beta Casa & Decoracao');

INSERT INTO products (product_id, merchant_id, name, price_cents) VALUES
    ('P-ALFA-1', 'loja-alfa', 'Fone de ouvido Bluetooth', 19990),
    ('P-ALFA-2', 'loja-alfa', 'Carregador USB-C 65W', 12990),
    ('P-ALFA-3', 'loja-alfa', 'Mouse sem fio', 8990),
    ('P-BETA-1', 'loja-beta', 'Luminaria de mesa', 15990),
    ('P-BETA-2', 'loja-beta', 'Jogo de toalhas', 9990);

INSERT INTO orders (order_id, merchant_id, courier_id, customer_name, total_cents, status) VALUES
    ('ORD-1001', 'loja-alfa', 'u-joao',  'Ana Souza',      19990, 'READY_FOR_PICKUP'),
    ('ORD-1002', 'loja-alfa', NULL,      'Bruno Lima',     21980, 'CREATED'),
    ('ORD-1003', 'loja-alfa', 'u-maria', 'Carla Mendes',    8990, 'DELIVERED'),
    ('ORD-2001', 'loja-beta', 'u-maria', 'Daniel Rocha',   15990, 'IN_TRANSIT'),
    ('ORD-2002', 'loja-beta', 'u-joao',  'Eduarda Alves',   9990, 'CONFIRMED');

INSERT INTO payouts (payout_id, merchant_id, period, gross_cents, fee_cents, net_cents, status) VALUES
    ('PAY-ALFA-2026-10', 'loja-alfa', '2026-10', 1250000, 150000, 1100000, 'PAID'),
    ('PAY-ALFA-2026-11', 'loja-alfa', '2026-11', 1480000, 177600, 1302400, 'PENDING'),
    ('PAY-BETA-2026-10', 'loja-beta', '2026-10',  830000,  99600,  730400, 'PAID'),
    ('PAY-BETA-2026-11', 'loja-beta', '2026-11',  910000, 109200,  800800, 'PENDING');
