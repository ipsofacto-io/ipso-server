package worker

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry"
)

const (
	checkDraftKind  = "check_draft"
	checkDraftQueue = "check_draft"
	// checkDraftWorkers bounds concurrent model calls per worker process so a burst of new decisions
	// does not saturate the gateway or provider rate limits.
	checkDraftWorkers = 2
	// checkDraftTimeout covers one template call plus up to three rule-drafting repair iterations and
	// their database reads and writes.
	checkDraftTimeout = 5 * time.Minute
	// Transient errors retry up to three times. Budget exhaustion cancels the job without retrying
	// this tick; the next hourly sweep re-enqueues it once the monthly window resets.
	checkDraftAttempts = 3
)

// errBudgetSpent is the whole text River stores when a check_draft job stops because the tenant spent its
// monthly LLM budget.
var errBudgetSpent = errors.New("draft check: budget spent")

// draftForDecisionFunc is proposals.DraftForDecision closed over the tenant's gateway functions. Tests
// replace it.
type draftForDecisionFunc func(ctx context.Context, db *sql.DB, tenant, decisionID uuid.UUID, version int, onOutcome proposals.DraftOutcomeFunc) (proposals.DraftResult, error)

// CheckDraftArgs is what the job carries: the tenant id, the decision id, and the version in force. It
// holds no decision title, statement, or fixture payload (ADR-0096, ADR-0176).
type CheckDraftArgs struct {
	Tenant   uuid.UUID `json:"tenant"`
	Decision uuid.UUID `json:"decision"`
	Version  int       `json:"version"`
}

// Kind is the kind of the job.
func (CheckDraftArgs) Kind() string { return checkDraftKind }

// InsertOpts puts the job in its own queue and makes it unique for its arguments while it waits, runs,
// or is due a retry, so one decision version is drafted at a time.
func (CheckDraftArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: checkDraftAttempts,
		Queue:       checkDraftQueue,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: activeStates()},
	}
}

// checkDraft runs the due check drafters for one decision version of the tenant this process serves.
type checkDraft struct {
	river.WorkerDefaults[CheckDraftArgs]
	db        *sql.DB
	tenant    uuid.UUID
	log       *slog.Logger
	telemetry *telemetry.Telemetry
	draft     draftForDecisionFunc
}

func (*checkDraft) Timeout(*river.Job[CheckDraftArgs]) time.Duration {
	return checkDraftTimeout
}

// Work refuses a job for another tenant before it touches the database. It passes an outcome callback to
// record bounded OTel counter metrics. Budget exhaustion cancels the job without retrying this tick so
// retries do not burn queue capacity; other errors are reduced so river.river_job.errors holds no
// decision text, SQL, or provider body.
func (w *checkDraft) Work(ctx context.Context, job *river.Job[CheckDraftArgs]) error {
	if job.Args.Tenant != w.tenant {
		w.log.WarnContext(ctx, "a job names another tenant, so it was cancelled", "job", job.ID, "tenant", w.tenant)
		return river.JobCancel(errOtherTenant)
	}
	onOutcome := func(drafter, outcome string) {
		w.telemetry.RecordCheckDraft(ctx, w.tenant, drafter, outcome)
	}
	res, err := w.draft(ctx, w.db, w.tenant, job.Args.Decision, job.Args.Version, onOutcome)
	if errors.Is(err, llmgw.ErrBudget) {
		w.log.InfoContext(ctx, "check draft stopped: monthly llm budget spent",
			"job", job.ID, "tenant", w.tenant, "decision", job.Args.Decision, "version", job.Args.Version)
		return river.JobCancel(errBudgetSpent)
	}
	if err != nil {
		return reduce("draft check", err)
	}
	if res.TemplateOutcome == "" && res.RuleOutcome == "" {
		w.log.InfoContext(ctx, "check draft skipped",
			"job", job.ID, "tenant", w.tenant, "decision", job.Args.Decision, "version", job.Args.Version,
			"outcome", "not due")
		return nil
	}
	w.log.InfoContext(ctx, "check draft finished",
		"job", job.ID, "tenant", w.tenant, "decision", job.Args.Decision, "version", job.Args.Version,
		"template_outcome", res.TemplateOutcome, "rule_outcome", res.RuleOutcome)
	return nil
}
