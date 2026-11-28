package worker

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry/telemetrytest"
)

func checkDraftSweepJobFor(tenant uuid.UUID) *river.Job[CheckDraftSweepArgs] {
	return &river.Job[CheckDraftSweepArgs]{
		JobRow: &rivertype.JobRow{ID: 41},
		Args:   CheckDraftSweepArgs{Tenant: tenant},
	}
}

func checkDraftJobFor(tenant, decision uuid.UUID, version int) *river.Job[CheckDraftArgs] {
	return &river.Job[CheckDraftArgs]{
		JobRow: &rivertype.JobRow{ID: 42},
		Args:   CheckDraftArgs{Tenant: tenant, Decision: decision, Version: version},
	}
}

func TestCheckDraftSweepCancelsAnotherTenantBeforeTouchingTheDB(t *testing.T) {
	w := &checkDraftSweep{
		tenant: tenantA,
		log:    slog.New(slog.DiscardHandler),
		due: func(context.Context, *sql.DB, uuid.UUID) ([]proposals.CheckDraftRef, error) {
			t.Error("sweep read due decisions for another tenant")
			return nil, nil
		},
		insert: func(context.Context, []CheckDraftArgs) (int, error) {
			t.Error("sweep queued jobs for another tenant")
			return 0, nil
		},
	}
	err := w.Work(t.Context(), checkDraftSweepJobFor(tenantB))
	var cancelled *river.JobCancelError
	if !errors.As(err, &cancelled) || strings.Contains(err.Error(), tenantA.String()) || strings.Contains(err.Error(), tenantB.String()) {
		t.Fatalf("err = %v, want cancellation naming no tenant", err)
	}
}

func TestCheckDraftSweepQueuesOneJobPerDueDecisionAndLogsCountsOnly(t *testing.T) {
	d2 := uuid.MustParse("00000000-0000-4000-8000-0000000000d2")
	refs := []proposals.CheckDraftRef{
		{DecisionID: decisionA, Version: 1},
		{DecisionID: d2, Version: 3},
	}
	var queued []CheckDraftArgs
	var logged bytes.Buffer
	w := &checkDraftSweep{
		tenant: tenantA,
		log:    slog.New(slog.NewJSONHandler(&logged, nil)),
		due: func(_ context.Context, _ *sql.DB, tenant uuid.UUID) ([]proposals.CheckDraftRef, error) {
			if tenant != tenantA {
				t.Errorf("due read for %s", tenant)
			}
			return refs, nil
		},
		insert: func(_ context.Context, jobs []CheckDraftArgs) (int, error) {
			queued = jobs
			return 1, nil
		},
	}
	if err := w.Work(t.Context(), checkDraftSweepJobFor(tenantA)); err != nil {
		t.Fatal(err)
	}
	want := []CheckDraftArgs{
		{Tenant: tenantA, Decision: decisionA, Version: 1},
		{Tenant: tenantA, Decision: d2, Version: 3},
	}
	if !reflect.DeepEqual(queued, want) {
		t.Errorf("queued %+v, want %+v", queued, want)
	}
	if !strings.Contains(logged.String(), `"due":2`) || !strings.Contains(logged.String(), `"queued":1`) {
		t.Errorf("log = %s", logged.String())
	}
	if strings.Contains(logged.String(), decisionA.String()) || strings.Contains(logged.String(), d2.String()) {
		t.Errorf("sweep log carried decision ids: %s", logged.String())
	}
}

func TestCheckDraftSweepReducesErrors(t *testing.T) {
	pgErr := &pgconn.PgError{Code: "23514", Message: "violates check constraint", Detail: "Failing row contains (" + canary + ")"}
	tests := []struct {
		name   string
		due    error
		insert error
		want   string
	}{
		{"due read failed", fmt.Errorf("wrap: %w", pgErr), nil, "read due check drafts: SQLSTATE 23514"},
		{"queue insert failed", nil, errors.New("broken: " + canary), "queue check drafts: failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := &checkDraftSweep{
				tenant: tenantA,
				log:    slog.New(slog.DiscardHandler),
				due: func(context.Context, *sql.DB, uuid.UUID) ([]proposals.CheckDraftRef, error) {
					return []proposals.CheckDraftRef{{DecisionID: decisionA, Version: 1}}, tc.due
				},
				insert: func(context.Context, []CheckDraftArgs) (int, error) { return 0, tc.insert },
			}
			err := w.Work(t.Context(), checkDraftSweepJobFor(tenantA))
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), canary) {
				t.Errorf("error leaked canary: %s", err)
			}
		})
	}
}

func TestCheckDraftCancelsAnotherTenantBeforeTouchingTheDB(t *testing.T) {
	w := &checkDraft{
		tenant: tenantA,
		log:    slog.New(slog.DiscardHandler),
		draft: func(context.Context, *sql.DB, uuid.UUID, uuid.UUID, int, proposals.DraftOutcomeFunc) (proposals.DraftResult, error) {
			t.Error("draft called for another tenant")
			return proposals.DraftResult{}, nil
		},
	}
	err := w.Work(t.Context(), checkDraftJobFor(tenantB, decisionA, 1))
	var cancelled *river.JobCancelError
	if !errors.As(err, &cancelled) || !strings.Contains(err.Error(), errOtherTenant.Error()) {
		t.Fatalf("err = %v, want %v cancellation", err, errOtherTenant)
	}
}

func TestCheckDraftCancelsOnBudgetWithoutRetryingAndRecordsMetric(t *testing.T) {
	tel, rec := telemetrytest.New(t)
	w := &checkDraft{
		tenant:    tenantA,
		log:       slog.New(slog.DiscardHandler),
		telemetry: tel,
		draft: func(_ context.Context, _ *sql.DB, _, _ uuid.UUID, _ int, onOutcome proposals.DraftOutcomeFunc) (proposals.DraftResult, error) {
			onOutcome(proposals.DrafterTemplate, proposals.DraftOutcomeBudget)
			return proposals.DraftResult{TemplateOutcome: proposals.DraftOutcomeBudget}, fmt.Errorf("gateway: %w (%s)", llmgw.ErrBudget, canary)
		},
	}
	err := w.Work(t.Context(), checkDraftJobFor(tenantA, decisionA, 2))
	var cancelled *river.JobCancelError
	if !errors.As(err, &cancelled) {
		t.Fatalf("err = %v, want JobCancelError so River does not retry budget exhaustion this tick", err)
	}
	if !strings.Contains(err.Error(), errBudgetSpent.Error()) || strings.Contains(err.Error(), canary) {
		t.Errorf("err = %v, want %q without canary", err, errBudgetSpent)
	}
	got := rec.SumPoints(t, telemetry.MetricCheckDraftAttempts)
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("check draft metrics = %+v", got)
	}
	attrs := telemetrytest.Attrs(got[0].Attributes.ToSlice())
	if attrs["ipso.check_draft.drafter"] != "template" || attrs["ipso.check_draft.outcome"] != "budget" || attrs["ipso.tenant.id"] != tenantA.String() {
		t.Errorf("attrs = %+v", attrs)
	}
	rec.CheckKeys(t)
}

func TestCheckDraftReducesTransientErrorsSoRiverRetriesWithoutLeakingBody(t *testing.T) {
	tel, rec := telemetrytest.New(t)
	w := &checkDraft{
		tenant:    tenantA,
		log:       slog.New(slog.DiscardHandler),
		telemetry: tel,
		draft: func(_ context.Context, _ *sql.DB, _, _ uuid.UUID, _ int, onOutcome proposals.DraftOutcomeFunc) (proposals.DraftResult, error) {
			onOutcome(proposals.DrafterRule, proposals.DraftOutcomeError)
			return proposals.DraftResult{RuleOutcome: proposals.DraftOutcomeError}, errors.New("provider 503: " + canary)
		},
	}
	err := w.Work(t.Context(), checkDraftJobFor(tenantA, decisionA, 1))
	if err == nil {
		t.Fatal("expected error")
	}
	var cancelled *river.JobCancelError
	if errors.As(err, &cancelled) {
		t.Fatalf("transient error was cancelled instead of retried: %v", err)
	}
	if err.Error() != "draft check: failed" || strings.Contains(err.Error(), canary) {
		t.Errorf("err = %q, want reduced error without canary", err)
	}
	got := rec.SumPoints(t, telemetry.MetricCheckDraftAttempts)
	if len(got) != 1 {
		t.Fatalf("check draft metrics = %+v", got)
	}
	attrs := telemetrytest.Attrs(got[0].Attributes.ToSlice())
	if attrs["ipso.check_draft.drafter"] != "rule" || attrs["ipso.check_draft.outcome"] != "error" {
		t.Errorf("attrs = %+v", attrs)
	}
	rec.CheckKeys(t)
}

func TestCheckDraftRecordsBothOutcomesAndLogsIdsOnly(t *testing.T) {
	tel, rec := telemetrytest.New(t)
	var logged bytes.Buffer
	w := &checkDraft{
		tenant:    tenantA,
		log:       slog.New(slog.NewJSONHandler(&logged, nil)),
		telemetry: tel,
		draft: func(_ context.Context, _ *sql.DB, tenant, dec uuid.UUID, ver int, onOutcome proposals.DraftOutcomeFunc) (proposals.DraftResult, error) {
			if tenant != tenantA || dec != decisionA || ver != 4 {
				t.Errorf("args = (%s, %s, %d)", tenant, dec, ver)
			}
			onOutcome(proposals.DrafterTemplate, proposals.DraftOutcomeProposed)
			onOutcome(proposals.DrafterRule, proposals.DraftOutcomeUnfit)
			return proposals.DraftResult{
				TemplateOutcome: proposals.DraftOutcomeProposed,
				RuleOutcome:     proposals.DraftOutcomeUnfit,
			}, nil
		},
	}
	if err := w.Work(t.Context(), checkDraftJobFor(tenantA, decisionA, 4)); err != nil {
		t.Fatal(err)
	}
	got := rec.SumPoints(t, telemetry.MetricCheckDraftAttempts)
	if len(got) != 2 {
		t.Fatalf("check draft metrics = %+v, want 2 series", got)
	}
	if !strings.Contains(logged.String(), `"template_outcome":"proposed"`) || !strings.Contains(logged.String(), `"rule_outcome":"unfit"`) {
		t.Errorf("log = %s", logged.String())
	}
	rec.CheckKeys(t)
}

func TestCheckDraftInsertOptsAndKinds(t *testing.T) {
	if (CheckDraftSweepArgs{}).Kind() != "check_draft_sweep" || (CheckDraftArgs{}).Kind() != "check_draft" {
		t.Fatalf("kinds = %q / %q", (CheckDraftSweepArgs{}).Kind(), (CheckDraftArgs{}).Kind())
	}
	for _, tc := range []struct {
		name     string
		opts     river.InsertOpts
		queue    string
		attempts int
	}{
		{"check_draft_sweep", CheckDraftSweepArgs{Tenant: tenantA}.InsertOpts(), checkDraftSweepQueue, checkDraftSweepAttempts},
		{"check_draft", CheckDraftArgs{Tenant: tenantA, Decision: decisionA, Version: 1}.InsertOpts(), checkDraftQueue, checkDraftAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.opts.Queue != tc.queue || tc.opts.MaxAttempts != tc.attempts {
				t.Errorf("opts = %+v, want queue %q attempts %d", tc.opts, tc.queue, tc.attempts)
			}
			if !tc.opts.UniqueOpts.ByArgs || !slices.Equal(tc.opts.UniqueOpts.ByState, activeStates()) {
				t.Errorf("unique = %+v", tc.opts.UniqueOpts)
			}
		})
	}
}
