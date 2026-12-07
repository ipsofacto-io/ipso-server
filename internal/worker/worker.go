// Package worker runs the job runtime of ADR-0096 for one tenant: River on the registry's PostgreSQL,
// started only after the gates of the api role (ADR-0097). The jobs built so far are the hourly waiver
// notice sweep, the premise sweep with its probes (prompt probes only with a gateway, ADR-0179), the sweep of the exports a tenant admin asks for
// with the job that builds each one (ADR-0111), the hourly chat digest (ADR-0138), and the hourly check
// drafting sweep with per-decision drafting jobs when the LLM gateway is configured (ADR-0176).
package worker

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/registry"
	"github.com/ipsofacto-io/ipso-server/internal/rls"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry"
	"github.com/ipsofacto-io/ipso-server/internal/tenancy"
	"github.com/ipsofacto-io/ipso/pkg/premisecheck"
)

const (
	// riverSchema is the schema goose makes River's tables in (ADR-0097).
	riverSchema = "river"
	// softStop is how long a running job may take to finish after the process is told to stop. Then its
	// context is cancelled. The Compose stop grace period is the same ten seconds.
	softStop = 10 * time.Second
)

// Config is what the worker needs to start.
type Config struct {
	// Pool connects as the application role. Run refuses a role that can bypass row-level security. It
	// has to be a session connection and not a transaction-mode pooler, because River listens for
	// notifications and ipso.tenant is set for one transaction.
	Pool *pgxpool.Pool
	// Tenant is the one tenant this process serves (single-tenant mode, ADR-0093). It must have a row. A
	// job that names another tenant is cancelled before it runs.
	Tenant uuid.UUID
	Log    *slog.Logger
	// Telemetry gives each job a span and a duration (ADR-0155). Nil observes nothing.
	Telemetry *telemetry.Telemetry
	// HeartbeatPath is the file the chart's probe reads (ADR-0140). Empty skips the file, which is how
	// the tests run. The command sets it, and the first write happens after the start gates pass.
	HeartbeatPath string
	// Gateway runs LLM calls for automatic check drafting (ADR-0176) and prompt premise probes (ADR-0179) under
	// the tenant's monthly budget and region routes. Nil leaves both disabled.
	Gateway *llmgw.Gateway
}

// Run runs the start gates, then works jobs until ctx ends. It fails before any job is fetched when the
// connected role could bypass row-level security, when the tenant has no row, or when River's tables are
// missing. When ctx ends, running jobs get softStop to finish.
func Run(ctx context.Context, cfg Config) error {
	return run(ctx, cfg, premisecheck.Client{})
}

// probeClient is premisecheck.Client: the GET and comparison of a JSON probe, and the GET of a prompt probe.
type probeClient interface {
	prober
	documentFetcher
}

// run is Run with the client that probes premises, which the integration tests replace with one that
// reaches a test server.
func run(ctx context.Context, cfg Config, probe probeClient) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.HeartbeatPath != "" {
		// The emptyDir outlives a container restart. Drop a file left by the previous process before the
		// gates. The exit path stops the writer and drops the file again, so a restart is not probed as
		// healthy. A kill that skips that exit can only look healthy until this process reaches this line.
		if err := clearHeartbeat(cfg.HeartbeatPath); err != nil {
			return fmt.Errorf("clear the heartbeat: %w", err)
		}
	}
	var beat *heart
	defer func() {
		if beat != nil {
			beat.stop()
		}
		if cfg.HeartbeatPath != "" {
			_ = clearHeartbeat(cfg.HeartbeatPath)
		}
	}()
	// The same pool serves River and the registry. Closing db does not close the pool.
	db := stdlib.OpenDBFromPool(cfg.Pool)
	defer func() { _ = db.Close() }()

	if err := rls.Check(ctx, db); err != nil {
		return err
	}
	if err := tenancy.Require(ctx, db, cfg.Tenant); err != nil {
		return err
	}
	if err := requireRiverTables(ctx, db); err != nil {
		return err
	}
	client, err := newClient(cfg, db, registry.Notify, probe)
	if err != nil {
		return err
	}
	if err := client.Start(ctx); err != nil {
		return fmt.Errorf("start the job client: %w", err)
	}
	if cfg.HeartbeatPath != "" {
		// The probe is a second process in this container. It can only see a file, because the worker
		// opens no listener (ADR-0097, ADR-0140). Write only after the job client is running, then keep
		// the file fresh until stop, which finishes before the exit path removes it.
		if err := writeHeartbeat(cfg.HeartbeatPath); err != nil {
			return fmt.Errorf("write the heartbeat: %w", err)
		}
		beat = startHeartbeat(ctx, cfg.HeartbeatPath, cfg.Log)
	}
	<-client.Stopped()
	if ctx.Err() == nil {
		return errors.New("the job client stopped")
	}
	return nil
}

func (c Config) validate() error {
	switch {
	case c.Pool == nil:
		return errors.New("a connection pool is required")
	case c.Tenant == uuid.Nil:
		return errors.New("a tenant is required")
	}
	return nil
}

// newClient builds the River client: one queue and one worker for each job kind, the periodic jobs, and
// no reindexer. The reindexer needs the table owner or MAINTAIN, and the application role has neither, so
// reindexing river_job is operations work (ADR-0097).
func newClient(cfg Config, db *sql.DB, notify notifyFunc, probe probeClient) (*river.Client[pgx.Tx], error) {
	workers := river.NewWorkers()
	river.AddWorker(workers, &waiverNotices{db: db, tenant: cfg.Tenant, log: cfg.Log, notify: notify})
	sweep := &premiseSweep{db: db, tenant: cfg.Tenant, log: cfg.Log, due: registry.DuePremises, insert: insertProbes}
	river.AddWorker(workers, sweep)
	river.AddWorker(workers, &premiseProbe{
		db: db, tenant: cfg.Tenant, log: cfg.Log,
		due: registry.DuePremise, allowed: registry.HostAllowed, probe: probe, record: registry.RecordEvaluation,
	})
	river.AddWorker(workers, &tenantExportSweep{
		db: db, tenant: cfg.Tenant, log: cfg.Log, sweep: tenancy.SweepExports, insert: insertExports,
	})
	river.AddWorker(workers, &tenantExport{
		db: db, tenant: cfg.Tenant, log: cfg.Log, run: tenancy.RunStoredExport, fail: tenancy.FailExport,
	})
	river.AddWorker(workers, &chatDigests{db: db, tenant: cfg.Tenant, log: cfg.Log})
	queues := map[string]river.QueueConfig{
		waiverNoticesQueue: {MaxWorkers: 1},
		premiseSweepQueue:  {MaxWorkers: 1},
		premiseProbeQueue:  {MaxWorkers: premiseProbeWorkers},
		// One export at a time: a tenant holds one, and each reads the whole tenant (ADR-0111).
		tenantExportSweepQueue: {MaxWorkers: 1},
		tenantExportQueue:      {MaxWorkers: 1},
		chatDigestsQueue:       {MaxWorkers: 1},
	}
	periodic := []*river.PeriodicJob{
		waiverNoticesPeriodic(cfg.Tenant),
		premiseSweepPeriodic(cfg.Tenant),
		tenantExportSweepPeriodic(cfg.Tenant),
		chatDigestsPeriodic(cfg.Tenant),
	}
	if cfg.Gateway != nil {
		gw := cfg.Gateway
		river.AddWorker(workers, &checkDraftSweep{
			db: db, tenant: cfg.Tenant, log: cfg.Log,
			due: proposals.DueCheckDrafts, insert: insertCheckDrafts,
		})
		river.AddWorker(workers, &checkDraft{
			db: db, tenant: cfg.Tenant, log: cfg.Log, telemetry: cfg.Telemetry,
			draft: func(ctx context.Context, db *sql.DB, tenant, decisionID uuid.UUID, version int, onOutcome proposals.DraftOutcomeFunc) (proposals.DraftResult, error) {
				return proposals.DraftForDecision(ctx, db, gw.For(tenant), gw.ForSchema(tenant), tenant, decisionID, version, onOutcome)
			},
		})
		sweep.insertPrompts = insertPremisePrompts
		river.AddWorker(workers, &premisePrompt{
			db: db, tenant: cfg.Tenant, log: cfg.Log,
			due: registry.DuePremise, allowed: registry.HostAllowed, fetch: probe, record: registry.RecordEvaluation,
			judge: func(ctx context.Context, tenant uuid.UUID, statement string, doc proposals.PremiseDocument) (proposals.PremiseVerdict, error) {
				return proposals.JudgePremise(ctx, gw.ForSchema(tenant), statement, doc)
			},
		})
		queues[premisePromptQueue] = river.QueueConfig{MaxWorkers: premisePromptWorkers}
		queues[checkDraftSweepQueue] = river.QueueConfig{MaxWorkers: 1}
		queues[checkDraftQueue] = river.QueueConfig{MaxWorkers: checkDraftWorkers}
		periodic = append(periodic, checkDraftSweepPeriodic(cfg.Tenant))
	}
	return river.NewClient(riverpgxv5.New(cfg.Pool), &river.Config{
		Logger:            cfg.Log,
		Middleware:        middleware(cfg),
		Schema:            riverSchema,
		Workers:           workers,
		Queues:            queues,
		PeriodicJobs:      periodic,
		ReindexerSchedule: river.NeverSchedule(),
		SoftStopTimeout:   softStop,
	})
}

// middleware is what runs around every job. Without telemetry there is none.
func middleware(cfg Config) []rivertype.Middleware {
	if cfg.Telemetry == nil {
		return nil
	}
	return []rivertype.Middleware{&observer{tel: cfg.Telemetry, tenant: cfg.Tenant}}
}

// requireRiverTables refuses to start when the schema was not migrated, which happens when the binary is
// upgraded before ipso-server migrate runs. Without it River would log an error for each fetch.
func requireRiverTables(ctx context.Context, db *sql.DB) error {
	var present bool
	err := db.QueryRowContext(ctx, `
		SELECT to_regclass('river.river_job') IS NOT NULL
		   AND to_regclass('river.river_leader') IS NOT NULL
		   AND to_regclass('river.river_queue') IS NOT NULL`).Scan(&present)
	if err != nil {
		return fmt.Errorf("read the river tables: %w", err)
	}
	if !present {
		return errors.New("the river tables are missing: run ipso-server migrate before the worker")
	}
	return nil
}
