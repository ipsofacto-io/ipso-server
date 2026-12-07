//go:build integration

package verification

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso-server/internal/pgtest"
)

const (
	// The checks of a decision under test: index 1 is advisory and the others are verdicts of a run.
	mixedChecks = `[{"engine":"semgrep"},{"engine":"llm-advisory"},{"engine":"llm"}]`
	plainChecks = `[{"engine":"semgrep"},{"engine":"semgrep"},{"engine":"llm"}]`
)

// versionOf records one version of a decision with the body fields and checks, valid over a tstzrange literal.
func (w *world) versionOf(t *testing.T, tenant, decision uuid.UUID, version int, fields, checks, valid string) {
	t.Helper()
	if _, err := pgtest.Exec(t.Context(), w.app, tenant.String(), `
		INSERT INTO registry.decision_version (decision_id, version, tenant_id, body, scope_refs, valid_period)
		VALUES ($1, $2, $3, $4::jsonb || jsonb_build_object('checks', $5::jsonb), ARRAY[$6::uuid], $7::text::tstzrange)`,
		decision, version, tenant, fields, checks, w.scope[tenant], valid); err != nil {
		t.Fatalf("record the decision: %v", err)
	}
}

// reportAt is a plan upload with one passing verdict for each index of the decision with edrID and slug.
func reportAt(t *testing.T, edrID, slug string, indexes ...int) Upload {
	t.Helper()
	return parsed(t, "plan", func(_, report map[string]any) {
		verdicts := make([]any, len(indexes))
		for i, index := range indexes {
			verdicts[i] = map[string]any{"decision_id": edrID, "slug": slug, "check_index": index, "mode": "block", "result": "pass", "violations": 0}
		}
		report["verdicts"] = verdicts
	})
}

func TestAnUploadForAnAdvisoryCheckIsRefusedWhole(t *testing.T) {
	const (
		withID  = `{"id":"` + idOne + `","slug":"use-tls"}`
		slugged = `{"slug":"use-tls"}`
		past    = `[2000-01-01,2020-01-01)`
		current = `[2020-01-01,)`
		always  = `[2000-01-01,)`
	)
	for name, tc := range map[string]struct {
		decide  func(w *world, d uuid.UUID)
		indexes []int
		refused bool
	}{
		"the advisory index": {func(w *world, d uuid.UUID) { w.versionOf(t, tenantA, d, 1, withID, mixedChecks, always) }, []int{1}, true},
		"a mixed report":     {func(w *world, d uuid.UUID) { w.versionOf(t, tenantA, d, 1, withID, mixedChecks, always) }, []int{0, 1, 2}, true},
		"a decision with no id, named by slug": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, slugged, mixedChecks, always)
		}, []int{1}, true},
		"a decision with an empty id": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, `{"id":"","slug":"use-tls"}`, mixedChecks, always)
		}, []int{1}, true},
		"a decision with a null id": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, `{"id":null,"slug":"use-tls"}`, mixedChecks, always)
		}, []int{1}, true},
		"advisory since the version in force": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, withID, plainChecks, past)
			w.versionOf(t, tenantA, d, 2, withID, mixedChecks, current)
		}, []int{1}, true},
		"every other engine": {func(w *world, d uuid.UUID) { w.versionOf(t, tenantA, d, 1, withID, mixedChecks, always) }, []int{0, 2}, false},
		"an index past the checks": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, withID, mixedChecks, always)
		}, []int{3}, false},
		"no such decision": {func(*world, uuid.UUID) {}, []int{1}, false},
		"advisory only in a past version": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, withID, mixedChecks, past)
			w.versionOf(t, tenantA, d, 2, withID, plainChecks, current)
		}, []int{1}, false},
		"advisory only in a version to come": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, withID, plainChecks, `[2000-01-01,2099-01-01)`)
			w.versionOf(t, tenantA, d, 2, withID, mixedChecks, `[2099-01-01,)`)
		}, []int{1}, false},
		"a decision with another id and the same slug": {func(w *world, d uuid.UUID) {
			w.versionOf(t, tenantA, d, 1, `{"id":"`+idTwo+`","slug":"use-tls"}`, mixedChecks, always)
		}, []int{1}, false},
		"the decision of another tenant": {func(w *world, d uuid.UUID) { w.versionOf(t, tenantB, d, 1, withID, mixedChecks, always) }, []int{1}, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			tc.decide(w, uuid.New())
			stored, err := Store(t.Context(), w.app, tenantA, run("acme/api", 1, 1), reportAt(t, idOne, "use-tls", tc.indexes...))
			uploads, verdicts := 1, len(tc.indexes)
			switch {
			case tc.refused:
				uploads, verdicts = 0, 0
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("error = %v, want ErrInvalid", err)
				}
			case err != nil || !stored.Created:
				t.Errorf("Store = %+v, %v", stored, err)
			}
			if n := w.count(t, `SELECT count(*) FROM verification.upload`); n != uploads {
				t.Errorf("%d uploads, want %d", n, uploads)
			}
			if n := w.count(t, `SELECT count(*) FROM verification.verdict`); n != verdicts {
				t.Errorf("%d verdicts, want %d", n, verdicts)
			}
		})
	}
}

// The rule runs inside the request, so it has to stay fast when a tenant has many advisory decisions and a
// report is at the cap. The bound is the default time of a request, far above what the query takes.
func TestTheAdvisoryRuleStaysFastForALargeReportAndRegistry(t *testing.T) {
	w := newWorld(t)
	if _, err := pgtest.Exec(t.Context(), w.app, tenantA.String(), `
		INSERT INTO registry.decision_version (decision_id, version, tenant_id, body, scope_refs, valid_period)
		SELECT gen_random_uuid(), 1, $1,
		       jsonb_build_object('id', 'other-' || n, 'slug', 'other-' || n, 'checks', $3::jsonb,
		                          'statement', (SELECT string_agg(md5(n::text || i::text), '') FROM generate_series(1, 128) AS i)),
		       ARRAY[$2::uuid], '[2000-01-01,)'::tstzrange
		FROM generate_series(1, 3000) AS n`,
		tenantA, w.scope[tenantA], mixedChecks); err != nil {
		t.Fatalf("record the decisions: %v", err)
	}
	indexes := make([]int, MaxVerdicts)
	for i := range indexes {
		indexes[i] = i
	}
	up := reportAt(t, idOne, "use-tls", indexes...)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stored, err := Store(ctx, w.app, tenantA, run("acme/api", 1, 1), up)
	if err != nil || stored.Verdicts != MaxVerdicts {
		t.Fatalf("Store = %+v, %v", stored, err)
	}
}

// A retry of a stored upload keeps the answer it had, whatever the decision says by then.
func TestARepeatOfAStoredUploadIsAnsweredAfterItsCheckTurnsAdvisory(t *testing.T) {
	w := newWorld(t)
	up := reportAt(t, idOne, "use-tls", 1)
	first, err := Store(t.Context(), w.app, tenantA, run("acme/api", 1, 1), up)
	if err != nil || !first.Created {
		t.Fatalf("Store = %+v, %v", first, err)
	}
	w.versionOf(t, tenantA, uuid.New(), 1, `{"id":"`+idOne+`","slug":"use-tls"}`, mixedChecks, `[2000-01-01,)`)

	again, err := Store(t.Context(), w.app, tenantA, run("acme/api", 1, 1), up)
	if err != nil || again.Created || again.ID != first.ID {
		t.Errorf("a repeat = %+v, %v", again, err)
	}
	if _, err := Store(t.Context(), w.app, tenantA, run("acme/api", 1, 2), up); !errors.Is(err, ErrInvalid) {
		t.Errorf("a new attempt: error = %v, want ErrInvalid", err)
	}
}
