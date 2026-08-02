CREATE TABLE agents (
    id UUID PRIMARY KEY,
    hostname TEXT NOT NULL,
    boot_id UUID NOT NULL,
    public_key TEXT,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE event_batches (
    id BIGSERIAL PRIMARY KEY,
    batch_id UUID NOT NULL UNIQUE,
    agent_id UUID NOT NULL REFERENCES agents(id),
    event_count INTEGER NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE events (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    agent_id UUID NOT NULL REFERENCES agents(id),
    batch_id UUID NOT NULL REFERENCES event_batches(batch_id),
    sequence_number BIGINT NOT NULL,
    schema_version INTEGER NOT NULL,
    observed_at BIGINT NOT NULL,
    hostname TEXT NOT NULL,
    boot_id UUID NOT NULL,
    pid BIGINT NOT NULL,
    ppid BIGINT NOT NULL,
    uid BIGINT NOT NULL,
    process_start_time BIGINT NOT NULL,
    executable TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, sequence_number)
);

CREATE INDEX events_agent_id_idx ON events (agent_id);
CREATE INDEX events_event_type_idx ON events (event_type);
CREATE INDEX events_pid_idx ON events (pid);
CREATE INDEX events_executable_idx ON events (executable);
CREATE INDEX events_observed_at_idx ON events (observed_at);
CREATE INDEX events_id_desc_idx ON events (id DESC);

CREATE TABLE rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    description TEXT,
    event_type TEXT,
    severity TEXT NOT NULL,
    definition JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES rules(id),
    event_id UUID NOT NULL REFERENCES events(event_id),
    agent_id UUID NOT NULL REFERENCES agents(id),
    severity TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (rule_id, event_id)
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
