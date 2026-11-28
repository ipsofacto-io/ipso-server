//go:build integration

package proposals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/pgtest"
	"github.com/ipsofacto-io/ipso-server/internal/registry"
)

func seedTenant(t *testing.T, db *sql.DB, tenant uuid.UUID) {
	t.Helper()
	if _, err := pgtest.Exec(t.Context(), db, tenant.String(), `
		INSERT INTO tenancy.tenant (tenant_id, name) VALUES ($1, 'synthetic tenant') ON CONFLICT DO NOTHING`, tenant); err != nil {
		t.Fatal(err)
	}
}

func seedDecisionInForce(t *testing.T, db *sql.DB, tenant uuid.UUID, version int, body map[string]any) uuid.UUID {
	t.Helper()
	seedTenant(t, db, tenant)
	decisionID := uuid.New()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var scopeID uuid.UUID
	if err := pgtest.Scan(t.Context(), db, tenant.String(), `
		INSERT INTO registry.scope (tenant_id, kind, selector)
		VALUES ($1, 'org', 'org-' || $2::text)
		RETURNING id`, []any{tenant, decisionID}, &scopeID); err != nil {
		t.Fatal(err)
	}
	validFrom := time.Now().Add(-time.Hour)
	if _, err := pgtest.Exec(t.Context(), db, tenant.String(), `
		INSERT INTO registry.decision_version (decision_id, version, tenant_id, body, scope_refs, valid_period)
		VALUES ($1, $2, $3, $4::jsonb, ARRAY[$5::uuid], tstzrange($6, NULL))`,
		decisionID, version, tenant, string(raw), scopeID, validFrom); err != nil {
		t.Fatal(err)
	}
	return decisionID
}

func seedHumanPrincipal(t *testing.T, db *sql.DB, tenant uuid.UUID) uuid.UUID {
	t.Helper()
	seedTenant(t, db, tenant)
	var id uuid.UUID
	if err := pgtest.Scan(t.Context(), db, tenant.String(), `
		INSERT INTO identity.principal (tenant_id, kind, name)
		VALUES ($1, 'human', 'Ada')
		RETURNING id`, []any{tenant}, &id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCheckDraftingTemplateAndRuleLifecycle(t *testing.T) {
	db := newDB(t)
	ctx := t.Context()
	person := seedHumanPrincipal(t, db, tenantA)

	// Eligible decision with no checks.
	dNoCheck := seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "Encrypt EBS volumes",
		"statement": "Every AWS EBS volume must be encrypted at rest.",
		"checks":    []any{},
	})
	// Eligible decision with only llm-advisory check.
	dAdvisoryOnly := seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "No .env writes",
		"statement": "No file whose name ends in .env is written to the repository.",
		"checks":    []any{map[string]any{"engine": "llm-advisory", "target": "diff"}},
	})
	// Ineligible: deterministic check present.
	_ = seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "Already checked",
		"statement": "Has OPA check.",
		"checks":    []any{map[string]any{"engine": "opa", "target": "terraform-plan", "ref": "ipso:aws/ebs-encrypted"}},
	})
	// Ineligible: sensitive decision.
	_ = seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "Sensitive rule",
		"statement": "Never send to model.",
		"sensitive": true,
	})

	// Attach person-written fixtures to dAdvisoryOnly.
	fixtures := []Fixture{
		{Tool: "Write", Path: "config/.env", Content: "KEY=1", Deny: true},
		{Tool: "Write", Path: "config/app.yaml", Content: "port: 8080", Deny: false},
	}
	err := tenantTx(ctx, db, tenantA, false, func(tx *sql.Tx) error {
		got, err := InsertCheckFixtures(ctx, tx, tenantA, person, dAdvisoryOnly, fixtures)
		if err != nil {
			return err
		}
		if got.DecisionID != dAdvisoryOnly || got.DecisionVersion != 1 || got.FixturesTotal != 2 {
			t.Fatalf("unexpected fixture set: %+v", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate fixtures for the same decision version are refused.
	err = tenantTx(ctx, db, tenantA, false, func(tx *sql.Tx) error {
		_, err := InsertCheckFixtures(ctx, tx, tenantA, person, dAdvisoryOnly, fixtures)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "check_fixture_once") {
		t.Fatalf("duplicate fixtures err = %v, want check_fixture_once", err)
	}

	// DueCheckDrafts sees exactly the two eligible decisions (and none for tenant B).
	due, err := DueCheckDrafts(ctx, db, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 2 {
		t.Fatalf("due = %+v, want 2", due)
	}
	dueB, err := DueCheckDrafts(ctx, db, tenantB)
	if err != nil {
		t.Fatal(err)
	}
	if len(dueB) != 0 {
		t.Fatalf("tenant B due = %+v, want 0", dueB)
	}

	// Draft template check for dNoCheck -> lands pending in check_proposal and records attempt.
	var recorded []string
	onOutcome := func(drafter, outcome string) { recorded = append(recorded, drafter+":"+outcome) }
	tmplLLM := &schemaLLM{scriptedLLM: scriptedLLM{answers: []string{`{"template":"aws/ebs-encrypted"}`, `{"fits":true}`}}}
	res, err := DraftForDecision(ctx, db, nil, tmplLLM.complete, tenantA, dNoCheck, 1, onOutcome)
	if err != nil {
		t.Fatal(err)
	}
	if res.TemplateOutcome != DraftOutcomeProposed || res.RuleOutcome != "" {
		t.Fatalf("res = %+v", res)
	}

	// Draft both template (none) and rule (proposed) for dAdvisoryOnly.
	noneLLM := &schemaLLM{scriptedLLM: scriptedLLM{answers: []string{`{"template":null}`}}}
	ruleAnswer := `{"difference":"denied path ends with .env","candidates":[{"rules":[{"when":[{"field":"path","op":"suffix","value":".env"}],"message":"no .env files"}]}]}`
	ruleLLM := &scriptedLLM{answers: []string{ruleAnswer}}
	res2, err := DraftForDecision(ctx, db, ruleLLM.complete, noneLLM.complete, tenantA, dAdvisoryOnly, 1, onOutcome)
	if err != nil {
		t.Fatal(err)
	}
	if res2.TemplateOutcome != DraftOutcomeNone || res2.RuleOutcome != DraftOutcomeProposed {
		t.Fatalf("res2 = %+v", res2)
	}

	// Both decisions are now satisfied and no longer due.
	dueAfter, err := DueCheckDrafts(ctx, db, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if len(dueAfter) != 0 {
		t.Fatalf("dueAfter = %+v, want 0", dueAfter)
	}

	// Calling DraftForDecision again makes zero LLM calls.
	zeroSchema := &schemaLLM{}
	zeroRule := &scriptedLLM{}
	resAgain, err := DraftForDecision(ctx, db, zeroRule.complete, zeroSchema.complete, tenantA, dAdvisoryOnly, 1, onOutcome)
	if err != nil || resAgain != (DraftResult{}) {
		t.Fatalf("again: res %+v err %v", resAgain, err)
	}
	if len(zeroSchema.users) != 0 || len(zeroRule.users) != 0 {
		t.Fatalf("expected zero model calls on repeat")
	}

	// Check proposals queue holds both pending checks (template + rule).
	queue := readChecks(t, db, tenantA, "")
	if len(queue.CheckProposals) != 2 {
		t.Fatalf("queue = %+v, want 2", queue.CheckProposals)
	}
	wantRecorded := "template:proposed,template:none,rule:proposed"
	if strings.Join(recorded, ",") != wantRecorded {
		t.Fatalf("recorded = %v, want %s", recorded, wantRecorded)
	}
}

func TestCheckDraftingTransientErrorsDoNotBurnAttempt(t *testing.T) {
	db := newDB(t)
	ctx := t.Context()
	d := seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "Encrypt EBS volumes",
		"statement": "Every EBS volume must be encrypted.",
	})

	budgetErr := func(context.Context, string, string, int, json.RawMessage) (llmgw.Completion, error) {
		return llmgw.Completion{}, llmgw.ErrBudget
	}
	var outcomes []string
	res, err := DraftForDecision(ctx, db, nil, budgetErr, tenantA, d, 1, func(drafter, outcome string) {
		outcomes = append(outcomes, drafter+":"+outcome)
	})
	if !errors.Is(err, llmgw.ErrBudget) {
		t.Fatalf("err = %v, want ErrBudget", err)
	}
	if res.TemplateOutcome != DraftOutcomeBudget {
		t.Fatalf("res = %+v", res)
	}
	// Still due because budget exhaustion did not record a terminal attempt.
	due, err := DueCheckDrafts(ctx, db, tenantA)
	if err != nil || len(due) != 1 || due[0].DecisionID != d {
		t.Fatalf("due = %+v err = %v", due, err)
	}

	// Next run with outside-catalog answer records terminal attempt and leaves due empty.
	outside := &schemaLLM{scriptedLLM: scriptedLLM{answers: []string{`{"template":"aws/not-real"}`}}}
	res, err = DraftForDecision(ctx, db, nil, outside.complete, tenantA, d, 1, func(drafter, outcome string) {
		outcomes = append(outcomes, drafter+":"+outcome)
	})
	if err != nil || res.TemplateOutcome != DraftOutcomeOutsideCatalog {
		t.Fatalf("outside: res %+v err %v", res, err)
	}
	due, err = DueCheckDrafts(ctx, db, tenantA)
	if err != nil || len(due) != 0 {
		t.Fatalf("after terminal attempt: due = %+v err = %v", due, err)
	}
	if strings.Join(outcomes, ",") != "template:budget,template:outside_catalog" {
		t.Fatalf("outcomes = %v", outcomes)
	}
}

func TestInsertCheckFixturesRequiresDecisionInForceAndHumanPrincipal(t *testing.T) {
	db := newDB(t)
	ctx := t.Context()
	person := seedHumanPrincipal(t, db, tenantA)
	fixtures := []Fixture{
		{Tool: "Write", Path: "a.env", Deny: true},
		{Tool: "Write", Path: "a.go", Deny: false},
	}

	// Missing decision returns registry.ErrNotFound.
	err := tenantTx(ctx, db, tenantA, false, func(tx *sql.Tx) error {
		_, err := InsertCheckFixtures(ctx, tx, tenantA, person, uuid.New(), fixtures)
		return err
	})
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("missing decision err = %v, want registry.ErrNotFound", err)
	}

	// Agent principal is refused by database trigger check_fixture_author.
	var agentID uuid.UUID
	if err := pgtest.Scan(ctx, db, tenantA.String(), `
		INSERT INTO identity.principal (tenant_id, kind, name, sponsor_id)
		VALUES ($1, 'agent', 'bot', $2)
		RETURNING id`, []any{tenantA, person}, &agentID); err != nil {
		t.Fatal(err)
	}
	d := seedDecisionInForce(t, db, tenantA, 1, map[string]any{"title": "No .env", "statement": "No .env files."})
	err = tenantTx(ctx, db, tenantA, false, func(tx *sql.Tx) error {
		_, err := InsertCheckFixtures(ctx, tx, tenantA, agentID, d, fixtures)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "human principal") {
		t.Fatalf("agent fixture insert err = %v, want human principal refusal", err)
	}
}

func TestTemplateTransientErrorDoesNotBlockRuleDrafter(t *testing.T) {
	db := newDB(t)
	ctx := t.Context()
	person := seedHumanPrincipal(t, db, tenantA)
	d := seedDecisionInForce(t, db, tenantA, 1, map[string]any{
		"title":     "No .env files",
		"statement": "Never write .env files.",
	})
	fixtures := []Fixture{
		{Tool: "Write", Path: "config/.env", Content: "KEY=1", Deny: true},
		{Tool: "Write", Path: "config/app.yaml", Content: "port: 8080", Deny: false},
	}
	if err := tenantTx(ctx, db, tenantA, false, func(tx *sql.Tx) error {
		_, err := InsertCheckFixtures(ctx, tx, tenantA, person, d, fixtures)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	tmplErr := errors.New("provider 503")
	failingTemplate := func(context.Context, string, string, int, json.RawMessage) (llmgw.Completion, error) {
		return llmgw.Completion{}, tmplErr
	}
	ruleAnswer := `{"difference":"denied path ends with .env","candidates":[{"rules":[{"when":[{"field":"path","op":"suffix","value":".env"}],"message":"no .env files"}]}]}`
	ruleLLM := &scriptedLLM{answers: []string{ruleAnswer}}

	res, err := DraftForDecision(ctx, db, ruleLLM.complete, failingTemplate, tenantA, d, 1, nil)
	if !errors.Is(err, tmplErr) {
		t.Fatalf("err = %v, want %v", err, tmplErr)
	}
	if res.TemplateOutcome != DraftOutcomeError || res.RuleOutcome != DraftOutcomeProposed {
		t.Fatalf("res = %+v, want template error and rule proposed", res)
	}
	if len(ruleLLM.users) != 1 {
		t.Fatalf("ruleLLM calls = %d, want 1", len(ruleLLM.users))
	}

	// Retry: template runs and completes; rule is already satisfied and makes zero LLM calls.
	okTemplate := &schemaLLM{scriptedLLM: scriptedLLM{answers: []string{`{"template":null}`}}}
	res2, err := DraftForDecision(ctx, db, ruleLLM.complete, okTemplate.complete, tenantA, d, 1, nil)
	if err != nil {
		t.Fatalf("retry err = %v", err)
	}
	if res2.TemplateOutcome != DraftOutcomeNone || res2.RuleOutcome != "" {
		t.Fatalf("retry res = %+v, want template none and rule skipped", res2)
	}
	if len(ruleLLM.users) != 1 {
		t.Fatalf("ruleLLM calls after retry = %d, want 1", len(ruleLLM.users))
	}
}
