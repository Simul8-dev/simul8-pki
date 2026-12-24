-- Simul8:Pki schema - the HTTP SMTP relay gateway and signed webhook receiver
-- (design reference: design/sentin8-simul8-simulators-design.md 2.1 COMM-4,
-- COMM-10, this file is the SQL truth for it).
--
-- Schema `mail`, database `simul8`, role `simul8_pki_service`
-- (bypass_rls: false). Every tenant table carries ENABLE + FORCE ROW LEVEL
-- SECURITY with the platform tenant predicate.

CREATE SCHEMA IF NOT EXISTS mail;

CREATE TABLE IF NOT EXISTS pki.simulators (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    family          text NOT NULL DEFAULT 'pki',
    simulator       text NOT NULL,
    enabled         boolean NOT NULL DEFAULT false,
    active_scenario text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (env_id, simulator)
);

CREATE TABLE IF NOT EXISTS pki.scenarios (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    family          text NOT NULL DEFAULT 'pki',
    simulator       text NOT NULL,
    name            text NOT NULL,
    description     text NOT NULL DEFAULT '',
    script          jsonb NOT NULL DEFAULT '{}',
    active          boolean NOT NULL DEFAULT false,
    activated_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (env_id, simulator, name)
);

CREATE TABLE IF NOT EXISTS pki.runs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    simulator       text NOT NULL,
    scenario        text,
    request         jsonb NOT NULL DEFAULT '{}',
    response        jsonb NOT NULL DEFAULT '{}',
    outcome         text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mail_runs_env_created
    ON pki.runs (env_id, created_at DESC);

CREATE TABLE IF NOT EXISTS pki.seeds (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          uuid NOT NULL,
    kind            text NOT NULL,
    row             jsonb NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mail_seeds_env_kind
    ON pki.seeds (env_id, kind);

CREATE TABLE IF NOT EXISTS pki.outbox (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              uuid NOT NULL,
    event_type          text NOT NULL,
    stream_family       text NOT NULL,
    payload             jsonb NOT NULL,
    publisher_id_token  text,
    publisher_subject   text,
    relayed             boolean NOT NULL DEFAULT false,
    relayed_at          timestamptz,
    relay_attempts      int NOT NULL DEFAULT 0,
    next_retry_at       timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mail_outbox_unrelayed
    ON pki.outbox (created_at) WHERE relayed = false;

CREATE TABLE IF NOT EXISTS pki.audit_journal (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id               uuid NOT NULL,
    action               text NOT NULL,
    target_resource_type text,
    target_resource_id   text,
    actor_user_id        text,
    actor_subject_type   text,
    severity             text NOT NULL DEFAULT 'info',
    correlation_id       text,
    before_state         jsonb,
    after_state          jsonb,
    details              jsonb,
    pushed               boolean NOT NULL DEFAULT false,
    pushed_at            timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_mail_audit_journal_unpushed
    ON pki.audit_journal (created_at) WHERE pushed = false;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['simulators', 'scenarios', 'runs', 'seeds'] LOOP
        EXECUTE format('ALTER TABLE pki.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE pki.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON pki.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON pki.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

ALTER TABLE pki.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE pki.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON pki.outbox;
CREATE POLICY outbox_select ON pki.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON pki.outbox;
CREATE POLICY outbox_insert ON pki.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON pki.outbox;
CREATE POLICY outbox_update ON pki.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE pki.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE pki.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON pki.audit_journal;
CREATE POLICY audit_journal_dml ON pki.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION pki.pki_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('pki_outbox_changed', NEW.id::text);
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS mail_outbox_notify ON pki.outbox;
CREATE TRIGGER mail_outbox_notify AFTER INSERT ON pki.outbox
    FOR EACH ROW EXECUTE FUNCTION pki.pki_notify_outbox();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'simul8_pki_service') THEN
        EXECUTE 'ALTER ROLE simul8_pki_service SET search_path = mail, simul8, public';
        EXECUTE 'GRANT USAGE ON SCHEMA mail TO simul8_pki_service';
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON '
             || 'pki.simulators, pki.scenarios, pki.runs, pki.seeds, pki.outbox '
             || 'TO simul8_pki_service';
        EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA mail TO simul8_pki_service';
        EXECUTE 'GRANT SELECT, INSERT ON pki.audit_journal TO simul8_pki_service';
        EXECUTE 'GRANT UPDATE (pushed, pushed_at) ON pki.audit_journal TO simul8_pki_service';
    END IF;
END $$;
