ALTER TABLE agents ADD COLUMN os TEXT;
ALTER TABLE agents ADD COLUMN kernel_version TEXT;
ALTER TABLE agents ALTER COLUMN boot_id DROP NOT NULL;

CREATE TABLE enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    used_by_agent UUID REFERENCES agents(id),
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
