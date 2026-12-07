//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/pgtest"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry/telemetrytest"
	"github.com/ipsofacto-io/ipso/pkg/premisecheck"
)

var (
	draftDecisionEligible  = uuid.MustParse("00000000-0000-4000-8000-0000000000e1")
	draftDecisionChecked   = uuid.MustParse("00000000-0000-4000-8000-0000000000e2")
	draftDecisionSensitive = uuid.MustParse("00000000-0000-4000-8000-0000000000e3")
	draftDecisionOtherTen  = uuid.MustParse("00000000-0000-4000-8000-0000000000e4")
	draftHumanPrincipal    = uuid.MustParse("00000000-0000-4000-8000-0000000000f1")
)

// fakeLLMTransport serves canned OpenAI-compatible chat completion replies to llmgw.Gateway.
// It inspects the request body to distinguish template selection, template verification, and rule drafting.
type fakeLLMTransport struct {
	mu    sync.Mutex
	calls int
}

func (f *fakeLLMTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	_ = req.Body.Close()
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()

	raw := string(body)
	var content string
	switch {
	case strings.Contains(raw, `"json_schema"`) && strings.Contains(raw, `"fits"`):
		content = `{"fits":true}`
	case strings.Contains(raw, `"json_schema"`):
		content = `{"template":"aws/ebs-encrypted"}`
	default:
		content = `{"difference":"denied path ends with .env","candidates":[{"rules":[{"when":[{"field":"path","op":"suffix","value":".env"}],"message":"no .env files"}]}]}`
	}
	respBody, _ := json.Marshal(map[string]any{
		"model": "mistral-medium-test",
		"choices": []map[string]any{
			{"message": map[string]any{"content": content}, "finish_reason": "stop"},
		},
		"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 30},
	})
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(respBody))),
	}, nil
}

func (f *fakeLLMTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (s *stack) startWithGateway(t *testing.T, tenant uuid.UUID, gw *llmgw.Gateway) (stop func()) {
	t.Helper()
	return s.startWithGatewayProbing(t, tenant, gw, premisecheck.Client{})
}

// startWithGatewayProbing is startWithGateway with the client that probes premises.
func (s *stack) startWithGatewayProbing(t *testing.T, tenant uuid.UUID, gw *llmgw.Gateway, probe probeClient) (stop func()) {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), s.database.DSN(pgtest.App))
	if err != nil {
		t.Fatal(err)
	}
	logs := &testLog{t: t}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, Config{
			Pool:      pool,
			Tenant:    tenant,
			Log:       slog.New(slog.NewTextHandler(logs, nil)),
			Telemetry: s.telemetry,
			Gateway:   gw,
		}, probe)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run returned %v after its context ended, want nil", err)
				}
			case <-time.After(30 * time.Second):
				t.Error("the worker did not stop")
			}
			pool.Close()
			logs.close()
		})
	}
	t.Cleanup(stop)
	return stop
}

func (s *stack) seedDecisionForDrafting(t *testing.T, tenant, decision uuid.UUID, body string) {
	t.Helper()
	var scopeID uuid.UUID
	if err := pgtest.Scan(t.Context(), s.app, tenant.String(), `
		INSERT INTO registry.scope (tenant_id, kind, selector)
		VALUES ($1, 'org', 'draft-' || $2::text)
		RETURNING id`, []any{tenant, decision}, &scopeID); err != nil {
		t.Fatalf("seed scope %s: %v", decision, err)
	}
	if _, err := pgtest.Exec(t.Context(), s.app, tenant.String(), `
		INSERT INTO registry.decision_version (tenant_id, decision_id, version, body, scope_refs, valid_period)
		VALUES ($1, $2, 1, $3::jsonb, ARRAY[$4::uuid], tstzrange(now() - interval '1 hour', NULL, '[)'))`,
		tenant, decision, body, scopeID); err != nil {
		t.Fatalf("seed decision %s: %v", decision, err)
	}
}

func (s *stack) seedHumanFixture(t *testing.T, tenant, decision uuid.UUID) {
	t.Helper()
	if _, err := pgtest.Exec(t.Context(), s.app, tenant.String(), `
		INSERT INTO identity.principal (id, tenant_id, kind, name)
		VALUES ($1, $2, 'human', 'Drafter Human')
		ON CONFLICT DO NOTHING`, draftHumanPrincipal, tenant); err != nil {
		t.Fatalf("seed human principal: %v", err)
	}
	fixtures := []proposals.Fixture{
		{Tool: "Write", Path: "config/.env", Content: "KEY=1", Deny: true},
		{Tool: "Write", Path: "config/app.yaml", Content: "port: 8080", Deny: false},
	}
	raw, _ := json.Marshal(fixtures)
	if _, err := pgtest.Exec(t.Context(), s.app, tenant.String(), `
		INSERT INTO proposals.check_fixture (tenant_id, decision_id, decision_version, fixtures, fixtures_total, principal_id)
		VALUES ($1, $2, 1, $3::jsonb, $4, $5)`,
		tenant, decision, string(raw), len(fixtures), draftHumanPrincipal); err != nil {
		t.Fatalf("seed check fixture: %v", err)
	}
}

func TestCheckDraftSweepAndWorkerDraftChecksOnceForEligibleDecisions(t *testing.T) {
	t.Setenv("IPSO_LLM_MISTRAL", "synthetic-worker-key")
	s := newStack(t)
	tel, rec := telemetrytest.New(t)
	s.telemetry = tel

	// Eligible decision (only llm-advisory check + person fixtures attached).
	s.seedDecisionForDrafting(t, tenantA, draftDecisionEligible, `{"id":"ADR-201","title":"Encrypt EBS volumes and ban .env files","statement":"Encrypt AWS EBS volumes and do not commit .env files.","checks":[{"engine":"llm-advisory"}]}`)
	s.seedHumanFixture(t, tenantA, draftDecisionEligible)
	// Already has a deterministic check -> ineligible.
	s.seedDecisionForDrafting(t, tenantA, draftDecisionChecked, `{"id":"ADR-202","title":"Already checked","statement":"Has an OPA check.","checks":[{"engine":"opa"}]}`)
	// Sensitive decision -> ineligible (ADR-0072).
	s.seedDecisionForDrafting(t, tenantA, draftDecisionSensitive, `{"id":"ADR-203","title":"Sensitive policy","statement":"Secret","sensitive":true}`)
	// Other tenant -> untouched by tenantA's worker.
	s.seedDecisionForDrafting(t, tenantB, draftDecisionOtherTen, `{"id":"ADR-204","title":"Other tenant","statement":"Should not be touched"}`)

	transport := &fakeLLMTransport{}
	gwCfg := llmgw.Config{
		Routes:        []llmgw.Route{{Name: "mistral", Provider: llmgw.Mistral, Model: "mistral-medium-test", KeyEnv: "IPSO_LLM_MISTRAL"}},
		Default:       []string{"mistral"},
		MonthlyTokens: 100000,
	}
	gw, err := llmgw.New(gwCfg, llmgw.PGLedger{DB: s.app}, &http.Client{Transport: transport}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("llmgw.New: %v", err)
	}

	stop := s.startWithGateway(t, tenantA, gw)
	eventually(t, "check_draft_sweep completed", func() bool {
		return s.jobs(t, `kind = 'check_draft_sweep' AND state = 'completed'`) >= 1
	})
	eventually(t, "check_draft completed", func() bool {
		return s.jobs(t, `kind = 'check_draft' AND state = 'completed'`) >= 1
	})
	stop()

	// Eligible decision has both template and rule proposals, plus both attempt rows.
	if n := s.count(t, tenantA, `SELECT count(*) FROM proposals.check_proposal WHERE decision_id = $1 AND status = 'pending'`, draftDecisionEligible); n != 2 {
		t.Errorf("pending proposals for eligible decision = %d, want 2 (template + rule)", n)
	}
	if n := s.count(t, tenantA, `SELECT count(*) FROM proposals.check_draft_attempt WHERE decision_id = $1 AND outcome = 'proposed'`, draftDecisionEligible); n != 2 {
		t.Errorf("proposed attempts for eligible decision = %d, want 2", n)
	}
	// Checked and sensitive decisions got nothing.
	if n := s.count(t, tenantA, `SELECT count(*) FROM proposals.check_draft_attempt WHERE decision_id IN ($1, $2)`, draftDecisionChecked, draftDecisionSensitive); n != 0 {
		t.Errorf("attempts for ineligible decisions = %d, want 0", n)
	}
	// Other tenant untouched.
	if n := s.count(t, tenantB, `SELECT count(*) FROM proposals.check_draft_attempt`); n != 0 {
		t.Errorf("other tenant attempts = %d, want 0", n)
	}
	// OTel metrics recorded both drafters.
	counts := rec.SumPoints(t, telemetry.MetricCheckDraftAttempts)
	if len(counts) != 2 {
		t.Errorf("check draft metric series = %+v, want 2 (template + rule)", counts)
	}
	rec.CheckKeys(t)

	// A second start sweeps again and makes zero new LLM calls because both drafters already recorded attempts.
	callsBefore := transport.count()
	sweepsBefore := s.jobs(t, `kind = 'check_draft_sweep' AND state = 'completed'`)
	stop2 := s.startWithGateway(t, tenantA, gw)
	eventually(t, "second sweep completed", func() bool {
		return s.jobs(t, `kind = 'check_draft_sweep' AND state = 'completed'`) > sweepsBefore
	})
	stop2()
	if transport.count() != callsBefore {
		t.Errorf("second sweep triggered %d extra LLM calls, want 0", transport.count()-callsBefore)
	}
}

func TestWorkerWithoutGatewayDoesNotScheduleCheckDraftSweep(t *testing.T) {
	s := newStack(t)
	s.seedDecisionForDrafting(t, tenantA, draftDecisionEligible, `{"id":"ADR-205","title":"No gateway","statement":"Should not be drafted"}`)

	stop := s.start(t, tenantA)
	eventually(t, "premise_sweep ran so worker is active", func() bool {
		return s.jobs(t, `kind = 'premise_sweep' AND state = 'completed'`) >= 1
	})
	stop()

	if n := s.jobs(t, `kind = 'check_draft_sweep'`); n != 0 {
		t.Errorf("check_draft_sweep jobs without gateway = %d, want 0", n)
	}
	if n := s.count(t, tenantA, `SELECT count(*) FROM proposals.check_draft_attempt`); n != 0 {
		t.Errorf("attempts without gateway = %d, want 0", n)
	}
}
