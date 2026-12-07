package worker

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/ipsofacto-io/ipso-server/internal/registry"
)

const (
	premiseSweepKind  = "premise_sweep"
	premiseSweepQueue = "premise_sweep"
	// The sweep reads what is due from the database clock, so an hour is enough for intervals counted in
	// days, and a skipped tick only delays the next one (ADR-0096).
	premiseSweepEvery    = time.Hour
	premiseSweepTimeout  = time.Minute
	premiseSweepAttempts = 3
	// probeInsertBatch bounds one InsertMany, so a tenant whose premises are all due at once is queued in
	// several statements and not in one.
	probeInsertBatch = 500
)

// dueFunc is registry.DuePremises. Tests replace it.
type dueFunc func(ctx context.Context, db *sql.DB, tenant uuid.UUID) ([]registry.DueRef, int, error)

// insertProbesFunc queues the probe jobs and returns how many were new. Tests replace it.
type insertProbesFunc func(ctx context.Context, jobs []PremiseProbeArgs) (int, error)

// insertPromptsFunc is insertProbesFunc for the prompt probes. Tests replace it.
type insertPromptsFunc func(ctx context.Context, jobs []PremisePromptArgs) (int, error)

// PremiseSweepArgs is what the job carries: the tenant id and nothing else (ADR-0096).
type PremiseSweepArgs struct {
	Tenant uuid.UUID `json:"tenant"`
}

// Kind is the kind of the job.
func (PremiseSweepArgs) Kind() string { return premiseSweepKind }

// InsertOpts puts the job in its own queue and makes it unique for its kind and tenant while it waits,
// runs, or is due a retry.
func (PremiseSweepArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: premiseSweepAttempts,
		Queue:       premiseSweepQueue,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: activeStates()},
	}
}

// premiseSweepPeriodic inserts the job every hour, and once when a client starts. Every worker that
// could lead has to run it, because River elects one leader for each database.
func premiseSweepPeriodic(tenant uuid.UUID) *river.PeriodicJob {
	return river.NewPeriodicJob(
		river.PeriodicInterval(premiseSweepEvery),
		func() (river.JobArgs, *river.InsertOpts) { return PremiseSweepArgs{Tenant: tenant}, nil },
		&river.PeriodicJobOpts{ID: premiseSweepKind, RunOnStart: true},
	)
}

// premiseSweep queues one probe job for each premise of the tenant that is due.
type premiseSweep struct {
	river.WorkerDefaults[PremiseSweepArgs]
	db     *sql.DB
	tenant uuid.UUID
	log    *slog.Logger
	due    dueFunc
	insert insertProbesFunc
	// insertPrompts is nil when the process has no gateway, and then no prompt premise is queued.
	insertPrompts insertPromptsFunc
}

func (*premiseSweep) Timeout(*river.Job[PremiseSweepArgs]) time.Duration {
	return premiseSweepTimeout
}

// Work refuses a job for another tenant before it touches the database, as waiver_notices does. A
// failure is stored as an operation and a cause class only. The log line holds counts and the tenant id,
// never a premise id or a URL.
func (w *premiseSweep) Work(ctx context.Context, job *river.Job[PremiseSweepArgs]) error {
	if job.Args.Tenant != w.tenant {
		w.log.WarnContext(ctx, "a job names another tenant, so it was cancelled", "job", job.ID, "tenant", w.tenant)
		return river.JobCancel(errOtherTenant)
	}
	refs, skipped, err := w.due(ctx, w.db, w.tenant)
	if err != nil {
		return reduce("read due premises", err)
	}
	var (
		jobs          []PremiseProbeArgs
		prompts       []PremisePromptArgs
		promptSkipped int
	)
	for _, due := range refs {
		switch {
		case !due.Prompt:
			jobs = append(jobs, PremiseProbeArgs{Tenant: w.tenant, Decision: due.Ref.Decision, Premise: due.Ref.ID})
		// A prompt probe needs a model, and the text of a sensitive decision is never sent to one (ADR-0179).
		case w.insertPrompts == nil || due.Sensitive:
			promptSkipped++
		default:
			prompts = append(prompts, PremisePromptArgs{Tenant: w.tenant, Decision: due.Ref.Decision, Premise: due.Ref.ID})
		}
	}
	queued, err := w.insert(ctx, jobs)
	if err != nil {
		return reduce("queue premise probes", err)
	}
	if len(prompts) > 0 {
		more, err := w.insertPrompts(ctx, prompts)
		if err != nil {
			return reduce("queue premise prompts", err)
		}
		queued += more
	}
	level := slog.LevelInfo
	if skipped > 0 || promptSkipped > 0 {
		// A premise the table cannot store, or a prompt premise this process does not send, is never probed, and
		// this line is the only sign of it.
		level = slog.LevelWarn
	}
	w.log.Log(ctx, level, "premise sweep", "job", job.ID, "tenant", w.tenant, "due", len(refs), "queued", queued,
		"skipped", skipped, "prompt_skipped", promptSkipped)
	return nil
}

// insertProbes queues the probe jobs. A job already waiting or running for the same premise is skipped by its
// unique options and is not counted.
func insertProbes(ctx context.Context, jobs []PremiseProbeArgs) (int, error) {
	return insertJobs(ctx, jobs)
}

// insertJobs queues the jobs through the client that runs the job that calls it, a batch at a time, and counts
// the ones that were not skipped as duplicates.
func insertJobs[T river.JobArgs](ctx context.Context, jobs []T) (int, error) {
	if len(jobs) == 0 {
		return 0, nil
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return 0, fmt.Errorf("find the job client: %w", err)
	}
	queued := 0
	for start := 0; start < len(jobs); start += probeInsertBatch {
		batch := jobs[start:min(start+probeInsertBatch, len(jobs))]
		params := make([]river.InsertManyParams, len(batch))
		for i := range batch {
			params[i] = river.InsertManyParams{Args: batch[i]}
		}
		results, err := client.InsertMany(ctx, params)
		if err != nil {
			return queued, fmt.Errorf("insert jobs: %w", err)
		}
		for _, result := range results {
			if !result.UniqueSkippedAsDuplicate {
				queued++
			}
		}
	}
	return queued, nil
}
