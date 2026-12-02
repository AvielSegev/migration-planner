-- +goose Up
-- +goose StatementBegin
CREATE TABLE assessment_transaction (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- No foreign key: a create transaction precedes the assessment itself.
    assessment_id VARCHAR(255) NOT NULL,
    assessment_name TEXT NOT NULL,
    org_id TEXT NOT NULL,
    username VARCHAR(255) NOT NULL,
    operation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT assessment_transaction_assessment_id_key UNIQUE (assessment_id)
);

CREATE INDEX idx_assessment_transaction_create
    ON assessment_transaction (org_id, username, assessment_name)
    WHERE operation = 'create';
CREATE INDEX idx_assessment_transaction_update
    ON assessment_transaction (assessment_id)
    WHERE operation = 'update';
CREATE INDEX idx_assessment_transaction_expiry
    ON assessment_transaction (expires_at);

CREATE SEQUENCE IF NOT EXISTS assessment_transaction_inventory_id_seq START 1;

CREATE TABLE assessment_transaction_inventory (
    id INTEGER PRIMARY KEY DEFAULT nextval('assessment_transaction_inventory_id_seq'),
    transaction_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    name TEXT NOT NULL,
    vcenter_id TEXT NOT NULL,
    vms_count INTEGER NOT NULL,
    hosts_count INTEGER NOT NULL,
    networks_count INTEGER NOT NULL,
    datastores_count INTEGER NOT NULL,
    version SMALLINT NOT NULL DEFAULT 1,
    inventory JSONB NOT NULL,
    CONSTRAINT assessment_transaction_inventory_transaction_vcenter_key
        UNIQUE (transaction_id, vcenter_id),
    CONSTRAINT assessment_transaction_inventory_transaction_fkey
        FOREIGN KEY (transaction_id)
        REFERENCES assessment_transaction (id)
        ON DELETE CASCADE
);

CREATE INDEX idx_assessment_transaction_inventory_transaction_id
    ON assessment_transaction_inventory (transaction_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE assessment_transaction_inventory;
DROP TABLE assessment_transaction;
DROP SEQUENCE IF EXISTS assessment_transaction_inventory_id_seq;
-- +goose StatementEnd
