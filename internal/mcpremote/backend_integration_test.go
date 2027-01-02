//go:build integration

package mcpremote

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso/pkg/mcptools"

	"github.com/ipsofacto-io/ipso-server/internal/identity"
	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/migrate"
	"github.com/ipsofacto-io/ipso-server/internal/pgtest"
)

var server *pgtest.Server

var otherTenant = uuid.MustParse("00000000-0000-4000-8000-00000000000b")

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	s, err := pgtest.Start(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = s.Terminate() }()
	server = s
	return m.Run()
}

type fixture struct {
	db     *sql.DB
	person uuid.UUID
	agent  uuid.UUID
	plain  uuid.UUID
	secret uuid.UUID
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	database := server.NewDatabase(t)
	if _, err := migrate.Run(t.Context(), database.DSN(pgtest.Migrate)); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	db := database.Open(t, pgtest.App)
	f := fixture{db: db, plain: uuid.New(), secret: uuid.New()}
	insert := func(query string, args ...any) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := pgtest.Scan(t.Context(), db, testTenant.String(), query, args, &id); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return id
	}
	principal := `INSERT INTO identity.principal (tenant_id, kind, name, sponsor_id) VALUES ($1, $2, $3, $4) RETURNING id`
	f.person = insert(principal, testTenant, identity.KindHuman, "Ada", nil)
	f.agent = insert(principal, testTenant, identity.KindAgent, "claude-code", f.person)
	org := insert(`INSERT INTO registry.scope (tenant_id, parent_id, kind, selector) VALUES ($1, NULL, 'org', 'acme') RETURNING id`, testTenant)
	decision := func(id uuid.UUID, body string) {
		t.Helper()
		_, err := pgtest.Exec(t.Context(), db, testTenant.String(), `
			INSERT INTO registry.decision_version (decision_id, version, tenant_id, body, scope_refs, valid_period)
			VALUES ($1, 1, $2, $3::jsonb, $4::uuid[], '[2026-01-01,)')`, id, testTenant, body, []uuid.UUID{org})
		if err != nil {
			t.Fatalf("insert the decision: %v", err)
		}
	}
	decision(f.plain, `{"slug":"use-tls","title":"Use TLS","status":"verified","criticality":"blocking","statement":"All traffic uses TLS.","sources":[{"url":"https://example.test/spec"}],"scope":[{"org":"acme"}],"checks":[{"engine":"opa","target":"agent-edit","mode":"block"}]}`)
	decision(f.secret, `{"slug":"vault-host","title":"Vault at vault.internal","status":"accepted","criticality":"blocking","statement":"Use vault.internal.","tags":["sensitive"],"sources":[{"url":"https://vault.internal/doc"}],"scope":[{"org":"acme"}]}`)
	return f
}

func (f fixture) backend(tenant, principal uuid.UUID) *Backend {
	return &Backend{DB: f.db, Caller: Caller{Tenant: tenant, Principal: principal}, Now: time.Now}
}

func TestBackendAnswersTheToolsFromTheRegistry(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	b := f.backend(testTenant, f.agent)

	out, err := b.Applicable(ctx, mcptools.ApplicableInput{Repo: "ACME/App", Paths: []string{"a.go", "b.go"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Decisions) != 2 {
		t.Fatalf("two paths must not repeat a decision: %+v", out.Decisions)
	}
	for _, item := range out.Decisions {
		switch item.Slug {
		case "use-tls":
			if item.Statement != "All traffic uses TLS." || item.State != "Verified" || len(item.Checks) != 1 || len(item.Sources) != 1 {
				t.Errorf("%+v", item)
			}
		case "vault-host":
			if !item.Sensitive || item.Title != "" || item.Statement != "" || len(item.Sources) != 0 {
				t.Errorf("sensitive text left the registry: %+v", item)
			}
		default:
			t.Errorf("%+v", item)
		}
	}
	if _, err := b.Applicable(ctx, mcptools.ApplicableInput{Repo: "not a repo"}); err == nil || !strings.Contains(err.Error(), "owner/name") {
		t.Fatalf("a bad repo: %v", err)
	}

	for _, ref := range []string{"use-tls", f.plain.String()} {
		got, err := b.Get(ctx, mcptools.GetInput{Ref: ref})
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if got.Decision.ID != f.plain.String() || !got.InForce {
			t.Fatalf("%s: %+v", ref, got)
		}
	}
	if _, err := b.Get(ctx, mcptools.GetInput{Ref: "use-tls", AsOfValid: "2020-01-01"}); err == nil {
		t.Fatal("a decision answered for a date before it")
	}
	if _, err := b.Get(ctx, mcptools.GetInput{Ref: "use-tls", AsOfTx: "2020-01-01T00:00:00Z"}); err == nil {
		t.Fatal("a decision answered for a time before it was recorded")
	}
	if _, err := b.Get(ctx, mcptools.GetInput{Ref: "use-tls", AsOfValid: "nope"}); err == nil {
		t.Fatal("a bad date")
	}

	if _, err := b.Evaluate(ctx, mcptools.EvaluateInput{Diff: "x"}); err == nil || !strings.Contains(err.Error(), "ipso mcp") {
		t.Fatalf("evaluate must point at the local server: %v", err)
	}
}

func TestBackendAProposalStaysPendingAndTheLogNamesTheSponsor(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	b := f.backend(testTenant, f.agent)

	out, err := b.Propose(ctx, mcptools.ProposeInput{Title: "Use int64 for money", Statement: "Money is int64 cents.", Rationale: "Rounding."})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "proposed" {
		t.Fatalf("%+v", out)
	}
	var status string
	var principal uuid.UUID
	if err := pgtest.Scan(ctx, f.db, testTenant.String(), `SELECT status, principal_id FROM proposals.agent_proposal WHERE tenant_id = $1 AND id = $2`, []any{testTenant, out.ProposalID}, &status, &principal); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || principal != f.agent {
		t.Fatalf("%s %s", status, principal)
	}
	if _, err := f.db.ExecContext(ctx, `INSERT INTO proposals.agent_proposal (tenant_id, principal_id, payload, status) VALUES ($1, $2, '{}', 'accepted')`, testTenant, f.agent); err == nil {
		t.Fatal("a proposal was stored as accepted")
	}
	for _, statement := range []string{`UPDATE proposals.agent_proposal SET status = 'accepted'`, `DELETE FROM proposals.agent_proposal`} {
		if _, err := f.db.ExecContext(ctx, statement); err == nil {
			t.Errorf("the application role ran %s", statement)
		}
	}
	for name, in := range map[string]mcptools.ProposeInput{
		"no title":  {Statement: "s", Rationale: "r"},
		"two lines": {Title: "a\nb", Statement: "s", Rationale: "r"},
		"no text":   {Title: "t", Rationale: "r"},
		"control":   {Title: "t", Statement: "a\x1b[31m", Rationale: "r"},
		"too long":  {Title: "t", Statement: strings.Repeat("x", maxProposalText+1), Rationale: "r"},
	} {
		if _, err := b.Propose(ctx, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := b.Applicable(ctx, mcptools.ApplicableInput{Repo: "acme/app"}); err != nil {
		t.Fatal(err)
	}
	actions, err := identity.Actions(ctx, f.db, testTenant, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) != 2 {
		t.Fatalf("%+v", actions)
	}
	for _, item := range actions {
		if item.ResponsibleName != "Ada" || item.PrincipalName != "claude-code" {
			t.Errorf("the log hides the sponsor: %+v", item)
		}
	}
	if actions[0].Action != mcptools.ToolApplicable || actions[1].Action != mcptools.ToolPropose || actions[1].Subject != "Use int64 for money" {
		t.Errorf("%+v", actions)
	}
}

func TestBackendACallThatCannotBeLoggedDoesNotRun(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	stranger := f.backend(testTenant, uuid.New())
	if _, err := stranger.Propose(ctx, mcptools.ProposeInput{Title: "t", Statement: "s", Rationale: "r"}); err == nil || !strings.Contains(err.Error(), "did not run") {
		t.Fatalf("err %v", err)
	}
	var rows int
	if err := pgtest.Scan(ctx, f.db, testTenant.String(), `SELECT count(*) FROM proposals.agent_proposal`, nil, &rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d proposals", rows)
	}
	if _, err := stranger.Applicable(ctx, mcptools.ApplicableInput{Repo: "acme/app"}); err == nil {
		t.Fatal("a read ran without a log entry")
	}
}

func TestBackendAnotherTenantSeesNothing(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	var outsider uuid.UUID
	if err := pgtest.Scan(ctx, f.db, otherTenant.String(), `INSERT INTO identity.principal (tenant_id, kind, name) VALUES ($1, 'human', 'Bea') RETURNING id`, []any{otherTenant}, &outsider); err != nil {
		t.Fatal(err)
	}
	b := f.backend(otherTenant, outsider)
	out, err := b.Applicable(ctx, mcptools.ApplicableInput{Repo: "acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Decisions) != 0 {
		t.Fatalf("%+v", out.Decisions)
	}
	if _, err := b.Get(ctx, mcptools.GetInput{Ref: f.plain.String()}); err == nil {
		t.Fatal("another tenant read a decision")
	}
	if _, err := f.backend(otherTenant, f.agent).Applicable(ctx, mcptools.ApplicableInput{Repo: "acme/app"}); err == nil {
		t.Fatal("a principal acted in another tenant")
	}
}

// TestBackendAsksForAnAnnotationOnlyWhenTheTenantOptedIn holds the gate of ADR-0172: an agent writes the
// text that starts the annotation of its proposal, so the lane gets the proposal only while the tenant's
// llm.tenant_policy sets allow_agent_proposal_relations. Authoring assistance alone does not.
func TestBackendAsksForAnAnnotationOnlyWhenTheTenantOptedIn(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	var asked []uuid.UUID
	b := f.backend(testTenant, f.agent)
	b.Annotate = func(tenant, proposal uuid.UUID) {
		if tenant != testTenant {
			t.Errorf("an annotation was asked for tenant %s", tenant)
		}
		// The lane reads the proposal on another connection, so it is asked for only after the commit.
		var n int
		if err := pgtest.Scan(ctx, f.db, testTenant.String(), `SELECT count(*) FROM proposals.agent_proposal WHERE tenant_id = $1 AND id = $2`,
			[]any{testTenant, proposal}, &n); err != nil || n != 1 {
			t.Errorf("an annotation was asked before the proposal was committed: %d rows, %v", n, err)
		}
		asked = append(asked, proposal)
	}
	propose := func() string {
		t.Helper()
		out, err := b.Propose(ctx, mcptools.ProposeInput{Title: "Use int64 for money", Statement: "Money is int64 cents.", Rationale: "Rounding."})
		if err != nil {
			t.Fatal(err)
		}
		return out.ProposalID
	}
	setPolicy := func(assist, relations bool) {
		t.Helper()
		if _, err := pgtest.Exec(ctx, f.db, testTenant.String(), `
			INSERT INTO llm.tenant_policy (tenant_id, allow_authoring_assist, allow_check_eval, allow_agent_proposal_relations)
			VALUES ($1, $2, false, $3)
			ON CONFLICT (tenant_id) DO UPDATE SET allow_authoring_assist = $2, allow_agent_proposal_relations = $3`,
			testTenant, assist, relations); err != nil {
			t.Fatal(err)
		}
	}

	propose()
	if _, err := pgtest.Exec(ctx, f.db, testTenant.String(), `INSERT INTO tenancy.tenant (tenant_id, name) VALUES ($1, 'synthetic tenant')`, testTenant); err != nil {
		t.Fatal(err)
	}
	setPolicy(true, false)
	propose()
	if len(asked) != 0 {
		t.Fatalf("an annotation was asked without the opt-in: %v", asked)
	}
	setPolicy(false, true)
	id := propose()
	if len(asked) != 1 || asked[0].String() != id {
		t.Fatalf("asked %v, want the proposal %s", asked, id)
	}
	setPolicy(false, false)
	propose()
	if len(asked) != 1 {
		t.Fatalf("an annotation was asked after the opt-out: %v", asked)
	}
}

// TestDraftingOverMCPCallsNoModelUntilTheTenantOptsIn holds the drafting path to its own switch (ADR-0161): with a
// gateway configured, a tenant with no policy causes no provider call, and turning decision extraction on does
// not open this path (ADR-0222).
func TestDraftingOverMCPCallsNoModelUntilTheTenantOptsIn(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	var calls atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(provider.Close)
	t.Setenv("IPSO_LLM_MISTRAL", "not-used-by-this-test")
	t.Setenv("IPSO_LLM_LOCAL", "test-key")
	gateway, err := llmgw.New(llmgw.Config{
		Routes:        []llmgw.Route{{Name: "mistral", Provider: llmgw.Mistral, Model: "mistral-medium-latest", KeyEnv: "IPSO_LLM_MISTRAL"}},
		Default:       []string{"mistral"},
		MonthlyTokens: 1_000_000,
		Tenants: map[string]llmgw.Tenant{testTenant.String(): {BYOK: []llmgw.Route{
			{Name: "local", Provider: llmgw.OpenAI, Endpoint: provider.URL, Model: "served-model", KeyEnv: "IPSO_LLM_LOCAL", AllowNonEU: true},
		}}},
	}, llmgw.PGLedger{DB: f.db}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	b := f.backend(testTenant, f.agent)
	b.Gateway = gateway
	draft := func() {
		t.Helper()
		// A provider that is down leaves the answer to the server's own rules, so only the calls matter here.
		_, _ = b.Verifiability(ctx, mcptools.VerifiabilityInput{Title: "Use int64 for money", Statement: "Money is int64 cents."})
		if _, err := b.Propose(ctx, mcptools.ProposeInput{Title: "Use int64 for money", Statement: "Money is int64 cents.", Rationale: "Rounding."}); err != nil {
			t.Fatal(err)
		}
	}
	draft()
	if calls.Load() != 0 {
		t.Fatalf("no policy: %d provider calls", calls.Load())
	}
	if _, err := pgtest.Exec(ctx, f.db, testTenant.String(), `INSERT INTO tenancy.tenant (tenant_id, name) VALUES ($1, 'synthetic tenant')`, testTenant); err != nil {
		t.Fatal(err)
	}
	set := func(policy llmgw.TenantPolicy) {
		t.Helper()
		if err := pgtest.WithTenant(ctx, f.db, testTenant.String(), func(tx *sql.Tx) error {
			_, err := llmgw.SetTenantPolicy(ctx, tx, testTenant, policy)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(llmgw.TenantPolicy{AllowDecisionExtraction: true})
	draft()
	if calls.Load() != 0 {
		t.Fatalf("extraction only: %d provider calls", calls.Load())
	}
	// The control: the same call reaches the provider once the tenant turns authoring assistance on.
	set(llmgw.TenantPolicy{AllowAuthoringAssist: true})
	draft()
	if calls.Load() == 0 {
		t.Fatal("authoring assistance is on and no call reached the provider, so this test proves nothing")
	}
}
