-- +goose Up
-- Automatic check drafting trigger state and person-written agent-edit fixtures (IPSO-192, ADR-0176).
--
-- proposals.check_draft_attempt records each completed model drafting outcome per decision version and
-- drafter ('template' or 'rule'), guaranteeing at most one terminal drafting attempt per drafter for a
-- decision version in force. Transient gateway or budget failures write no row so a later sweep can retry.
--
-- proposals.check_fixture holds one insert-only set of person-written agent-edit fixtures for a decision
-- version, authored by a human principal and read by the worker's DraftCheck pipeline. Both tables are
-- insert-only for ipso_app and read registry decisions only through the Go API (ADR-0085).

CREATE TABLE proposals.check_draft_attempt (
    tenant_id        uuid      NOT NULL,
    decision_id      uuid      NOT NULL,
    decision_version integer   NOT NULL,
    drafter          text      NOT NULL,
    outcome          text      NOT NULL,
    sys_period       tstzrange NOT NULL DEFAULT tstzrange(clock_timestamp(), NULL),
    PRIMARY KEY (tenant_id, decision_id, decision_version, drafter),
    CONSTRAINT check_draft_attempt_tenant FOREIGN KEY (tenant_id) REFERENCES tenancy.tenant (tenant_id),
    CONSTRAINT check_draft_attempt_version CHECK (decision_version >= 1),
    CONSTRAINT check_draft_attempt_drafter CHECK (drafter IN ('template', 'rule')),
    CONSTRAINT check_draft_attempt_outcome CHECK (
        outcome IN ('proposed', 'none', 'unfit', 'outside_catalog', 'malformed', 'failed')),
    CONSTRAINT check_draft_attempt_sys_period_open CHECK (upper(sys_period) IS NULL)
);

CREATE TABLE proposals.check_fixture (
    tenant_id        uuid      NOT NULL,
    id               uuid      NOT NULL DEFAULT uuidv7(),
    decision_id      uuid      NOT NULL,
    decision_version integer   NOT NULL,
    fixtures         jsonb     NOT NULL,
    fixtures_total   integer   NOT NULL,
    principal_id     uuid      NOT NULL,
    sys_period       tstzrange NOT NULL DEFAULT tstzrange(clock_timestamp(), NULL),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT check_fixture_tenant FOREIGN KEY (tenant_id) REFERENCES tenancy.tenant (tenant_id),
    CONSTRAINT check_fixture_principal FOREIGN KEY (tenant_id, principal_id)
        REFERENCES identity.principal (tenant_id, id),
    CONSTRAINT check_fixture_once UNIQUE (tenant_id, decision_id, decision_version),
    CONSTRAINT check_fixture_version CHECK (decision_version >= 1),
    CONSTRAINT check_fixture_fixtures CHECK (
        jsonb_typeof(fixtures) = 'array'
        AND jsonb_array_length(fixtures) = fixtures_total
        AND fixtures_total BETWEEN 2 AND 50
        AND octet_length(fixtures::text) <= 2097152),
    CONSTRAINT check_fixture_sys_period_open CHECK (upper(sys_period) IS NULL)
);

CREATE TRIGGER check_draft_attempt_open_sys_period
    BEFORE INSERT ON proposals.check_draft_attempt
    FOR EACH ROW EXECUTE FUNCTION registry.open_sys_period();

CREATE TRIGGER check_fixture_author
    BEFORE INSERT ON proposals.check_fixture
    FOR EACH ROW EXECUTE FUNCTION proposals.require_human_author();

CREATE TRIGGER check_fixture_open_sys_period
    BEFORE INSERT ON proposals.check_fixture
    FOR EACH ROW EXECUTE FUNCTION registry.open_sys_period();

ALTER TABLE proposals.check_draft_attempt ENABLE ROW LEVEL SECURITY;
ALTER TABLE proposals.check_draft_attempt FORCE ROW LEVEL SECURITY;
ALTER TABLE proposals.check_fixture ENABLE ROW LEVEL SECURITY;
ALTER TABLE proposals.check_fixture FORCE ROW LEVEL SECURITY;

CREATE POLICY app_select ON proposals.check_draft_attempt FOR SELECT TO ipso_app
    USING (tenant_id = ipso.current_tenant());
CREATE POLICY app_insert ON proposals.check_draft_attempt FOR INSERT TO ipso_app
    WITH CHECK (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_select ON proposals.check_draft_attempt FOR SELECT TO ipso_migrate
    USING (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_insert ON proposals.check_draft_attempt FOR INSERT TO ipso_migrate
    WITH CHECK (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_delete ON proposals.check_draft_attempt FOR DELETE TO ipso_migrate
    USING (tenant_id = ipso.current_tenant());

CREATE POLICY app_select ON proposals.check_fixture FOR SELECT TO ipso_app
    USING (tenant_id = ipso.current_tenant());
CREATE POLICY app_insert ON proposals.check_fixture FOR INSERT TO ipso_app
    WITH CHECK (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_select ON proposals.check_fixture FOR SELECT TO ipso_migrate
    USING (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_insert ON proposals.check_fixture FOR INSERT TO ipso_migrate
    WITH CHECK (tenant_id = ipso.current_tenant());
CREATE POLICY migrate_delete ON proposals.check_fixture FOR DELETE TO ipso_migrate
    USING (tenant_id = ipso.current_tenant());

GRANT SELECT, INSERT ON proposals.check_draft_attempt TO ipso_app;
GRANT SELECT, INSERT ON proposals.check_fixture TO ipso_app;
