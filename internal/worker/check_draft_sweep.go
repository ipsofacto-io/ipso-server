package worker

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/ipsofacto-io/ipso-server/internal/proposals"
)

const (
	checkDraftSweepKind  = "check_draft_sweep"
	checkDraftSweepQueue = "check_draft_sweep"
	// The sweep runs hourly and once on worker start (ADR-0176). Each decision version is attempted at
	// most once per drafter, so a skipped tick only delays drafting for newly created decisions. Five
	// minutes covers large tenants paginating all decisions in force and inserting jobs in batches.
	checkDraftSweepEvery    = time.Hour
	checkDraftSweepTimeout  = 5 * time.Minute
	checkDraftSweepAttempts = 3
)

// dueCheckDraftsFunc is proposals.DueCheckDrafts. Tests replace it.
type dueCheckDraftsFunc func(ctx context.Context, db *sql.DB, tenant uuid.UUID) ([]proposals.CheckDraftRef, error)

// insertCheckDraftsFunc queues the check drafting jobs and returns how many were new. Tests replace it.
type insertCheckDraftsFunc func(ctx context.Context, jobs []CheckDraftArgs) (int, error)

// CheckDraftSweepArgs is what the job carries: the tenant id and nothing else (ADR-0096, ADR-0176).
type CheckDraftSweepArgs struct {
	Tenant uuid.UUID `json:"tenant"`
}

// Kind is the kind of the job.
func (CheckDraftSweepArgs) Kind() string { return checkDraftSweepKind }

// InsertOpts puts the job in its own queue and makes it unique for its kind and tenant while it waits,
// runs, or is due a retry.
func (CheckDraftSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: checkDraftSweepAttempts,
		Queue:       checkDraftSweepQueue,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: activeStates()},
	}
}

// checkDraftSweepPeriodic inserts the job every hour, and once when a client starts. Only workers with an
// LLM gateway configured register it (ADR-0176).
func checkDraftSweepPeriodic(tenant uuid.UUID) *river.PeriodicJob {
	return river.NewPeriodicJob(
		river.PeriodicInterval(checkDraftSweepEvery),
		func() (river.JobArgs, *river.InsertOpts) { return CheckDraftSweepArgs{Tenant: tenant}, nil },
		&river.PeriodicJobOpts{ID: checkDraftSweepKind, RunOnStart: true},
	)
}

// checkDraftSweep queues one check_draft job for each eligible decision version in force that is due for
// template or rule check drafting.
type checkDraftSweep struct {
	river.WorkerDefaults[CheckDraftSweepArgs]
	db     *sql.DB
	tenant uuid.UUID
	log    *slog.Logger
	due    dueCheckDraftsFunc
	insert insertCheckDraftsFunc
}

func (*checkDraftSweep) Timeout(*river.Job[CheckDraftSweepArgs]) time.Duration {
	return checkDraftSweepTimeout
}

// Work refuses a job for another tenant before it touches the database. Failures are reduced to an
// operation and a cause class only. The log line holds counts and the tenant id, never decision text.
func (w *checkDraftSweep) Work(ctx context.Context, job *river.Job[CheckDraftSweepArgs]) error {
	if job.Args.Tenant != w.tenant {
		w.log.WarnContext(ctx, "a job names another tenant, so it was cancelled", "job", job.ID, "tenant", w.tenant)
		return river.JobCancel(errOtherTenant)
	}
	refs, err := w.due(ctx, w.db, w.tenant)
	if err != nil {
		return reduce("read due check drafts", err)
	}
	jobs := make([]CheckDraftArgs, len(refs))
	for i, ref := range refs {
		jobs[i] = CheckDraftArgs{Tenant: w.tenant, Decision: ref.DecisionID, Version: ref.Version}
	}
	queued, err := w.insert(ctx, jobs)
	if err != nil {
		return reduce("queue check drafts", err)
	}
	w.log.InfoContext(ctx, "check draft sweep", "job", job.ID, "tenant", w.tenant, "due", len(refs), "queued", queued)
	return nil
}

// insertCheckDrafts queues the check drafting jobs. A job already waiting or running for the same
// decision version is skipped by its unique options and is not counted.
func insertCheckDrafts(ctx context.Context, jobs []CheckDraftArgs) (int, error) {
	return insertJobs(ctx, jobs)
}
