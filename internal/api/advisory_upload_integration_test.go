//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso-server/internal/authn"
	"github.com/ipsofacto-io/ipso-server/internal/verification"
)

const decisionAdvised = "01M7D1V1SEDCHECKS000000001"

// advised records a decision in force on acme/api whose check 1 is advisory and whose checks 0 and 2 are not.
func (f *fixture) advised(t *testing.T) {
	t.Helper()
	f.exec(t, `
		INSERT INTO registry.decision_version (decision_id, version, tenant_id, body, scope_refs, valid_period)
		VALUES ($2, 1, $1, $3::jsonb, ARRAY[$4::uuid], '[2026-01-01,)'::tstzrange)`,
		tenantA, uuid.New(),
		`{"id":"`+decisionAdvised+`","slug":"review-prose","title":"Review prose","checks":[{"engine":"semgrep"},{"engine":"llm-advisory"},{"engine":"llm"}]}`,
		f.repo)
}

// advisedBody is a plan report with one passing verdict for each index of the decision with edrID and slug.
func advisedBody(t *testing.T, edrID, slug string, indexes ...int) []byte {
	t.Helper()
	return uploadBody(t, func(_, report map[string]any) {
		verdicts := make([]any, len(indexes))
		for i, index := range indexes {
			verdicts[i] = map[string]any{"decision_id": edrID, "slug": slug, "check_index": index, "mode": "block", "result": "pass", "violations": 0}
		}
		report["verdicts"] = verdicts
	})
}

func TestAnUploadForAnAdvisoryCheckIsAnsweredWithBadRequest(t *testing.T) {
	f := newFixture(t)
	f.advised(t)
	handler, runs := f.uploadHandler(t, Limits{})
	runs.maps[501] = Mapping{Tenant: tenantA, Installation: 42}
	c := newContract(t)
	post := func(repo string, body []byte) *httptest.ResponseRecorder {
		return c.exchange(t, handler, http.MethodPost, "/v1/verdicts", runs.token(repo, 501, 8001, 1), "application/json", body)
	}

	for name, indexes := range map[string][]int{"the advisory index": {1}, "a mixed report": {0, 1, 2}} {
		w := post("acme/advised", advisedBody(t, decisionAdvised, "review-prose", indexes...))
		if w.Code != http.StatusBadRequest || errorOf(t, w) != errInvalidQuery {
			t.Errorf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
	}
	if n := f.count(t, tenantA, "verification.upload", "acme/advised"); n != 0 {
		t.Errorf("%d refused uploads were stored", n)
	}

	for name, tc := range map[string]struct {
		repo string
		body []byte
	}{
		"the other engines":   {"acme/other-engines", advisedBody(t, decisionAdvised, "review-prose", 0, 2)},
		"an unknown decision": {"acme/unknown", advisedBody(t, decisionTLS, "not-recorded", 1)},
	} {
		if w := post(tc.repo, tc.body); w.Code != http.StatusCreated {
			t.Errorf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
		if f.count(t, tenantA, "verification.verdict", tc.repo) == 0 {
			t.Errorf("%s: no verdict stored", name)
		}
	}
}

func TestALiveUploadForAnAdvisoryCheckIsAnsweredWithBadRequest(t *testing.T) {
	f := newFixture(t)
	f.advised(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	pin := verification.AgentPin{
		ID: uuid.New(), Tenant: tenantA, Name: "prod-agent", Repo: "acme/api", Env: "prod",
		PinSHA256: hex.EncodeToString(digest[:]), PublicKeyDER: der,
	}
	people, _, err := authn.Discover(t.Context(), f.auth.Server.Client(), f.auth.Server.URL, audience)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		DB:       f.db,
		Verifier: people,
		Callers:  func(context.Context, authn.Claims) (Caller, bool) { return Caller{}, false },
		Policy:   testPolicy(t),
		LiveUploads: &LiveUploads{LookupPin: func(context.Context, string) (verification.AgentPin, SessionStatus) {
			return pin, SessionFound
		}},
		Now: f.databaseNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := newContract(t)
	post := func(body []byte) *httptest.ResponseRecorder {
		t.Helper()
		ts := f.databaseNow().UTC().Format(time.RFC3339)
		signature, err := verification.SignLivePayload(private, ts, body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/v1/verdicts/live", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Ipso-Agent-Pin", "sha256:"+pin.PinSHA256)
		request.Header.Set("X-Ipso-Timestamp", ts)
		request.Header.Set("X-Ipso-Signature", signature)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request)
		if ok, problems := c.validator.ValidateHttpResponse(request, w.Result()); !ok {
			t.Errorf("the answer %d is not the document's: %v", w.Code, problems)
		}
		return w
	}

	// The fixture may already hold uploads of acme/api, so what this test stores is counted from here.
	uploads, verdicts := f.count(t, tenantA, "verification.upload", "acme/api"), f.count(t, tenantA, "verification.verdict", "acme/api")
	for name, indexes := range map[string][]int{"the advisory index": {1}, "a mixed report": {0, 1, 2}} {
		w := post(advisedBody(t, decisionAdvised, "review-prose", indexes...))
		if w.Code != http.StatusBadRequest || errorOf(t, w) != errInvalidQuery {
			t.Errorf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
	}
	if n := f.count(t, tenantA, "verification.upload", "acme/api") - uploads; n != 0 {
		t.Errorf("%d refused uploads were stored", n)
	}
	// A live report may only name a decision in force for the pin, as before (ADR-0162).
	if w := post(advisedBody(t, decisionTLS, "not-recorded", 1)); w.Code != http.StatusForbidden {
		t.Errorf("an unknown decision: status %d: %s", w.Code, w.Body.String())
	}
	if w := post(advisedBody(t, decisionAdvised, "review-prose", 0, 2)); w.Code != http.StatusCreated {
		t.Errorf("the other engines: status %d: %s", w.Code, w.Body.String())
	}
	if n := f.count(t, tenantA, "verification.verdict", "acme/api") - verdicts; n != 2 {
		t.Errorf("%d live verdicts, want 2", n)
	}
}
