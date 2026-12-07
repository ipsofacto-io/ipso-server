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
	"github.com/ipsofacto-io/ipso-server/internal/registry"
	"github.com/ipsofacto-io/ipso/pkg/premisecheck"
)

const (
	premisePromptKind  = "premise_prompt"
	premisePromptQueue = "premise_prompt"
	// premisePromptWorkers bounds the model calls of one process.
	premisePromptWorkers = 2
	// One fetch of at most ten seconds, then one model call, which the gateway may try on a second route.
	premisePromptTimeout = 5 * time.Minute
	// As premise_probe: a probe that did not finish is tried again, and one that wrote its evaluation is not.
	premisePromptAttempts = 3
)

// documentFetcher is premisecheck.Client. Tests replace it.
type documentFetcher interface {
	Fetch(ctx context.Context, rawURL string) premisecheck.Document
}

// judgeFunc is proposals.JudgePremise closed over the gateway of the tenant. Tests replace it.
type judgeFunc func(ctx context.Context, tenant uuid.UUID, statement string, doc proposals.PremiseDocument) (proposals.PremiseVerdict, error)

// PremisePromptArgs is what the job carries, as PremiseProbeArgs: ids only (ADR-0096).
type PremisePromptArgs struct {
	Tenant   uuid.UUID `json:"tenant"`
	Decision uuid.UUID `json:"decision"`
	Premise  string    `json:"premise"`
}

// Kind is the kind of the job.
func (PremisePromptArgs) Kind() string { return premisePromptKind }

// InsertOpts puts the job in its own queue and makes it unique for its arguments while it waits, runs,
// or is due a retry, so one premise is probed at a time.
func (PremisePromptArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		MaxAttempts: premisePromptAttempts,
		Queue:       premisePromptQueue,
		UniqueOpts:  river.UniqueOpts{ByArgs: true, ByState: activeStates()},
	}
}

// premisePrompt re-checks one prompt premise of the tenant this process serves (ADR-0179). It is registered only
// when the process has a gateway.
type premisePrompt struct {
	river.WorkerDefaults[PremisePromptArgs]
	db      *sql.DB
	tenant  uuid.UUID
	log     *slog.Logger
	due     dueOneFunc
	allowed hostAllowedFunc
	fetch   documentFetcher
	judge   judgeFunc
	record  recordFunc
}

func (*premisePrompt) Timeout(*river.Job[PremisePromptArgs]) time.Duration {
	return premisePromptTimeout
}

// Work follows premiseProbe: another tenant's job is cancelled, the premise is read again, and a host the tenant
// has not allowed is an error with no lookup and no request. The text of a sensitive decision is never sent, so
// such a job writes nothing. Every other outcome is one evaluation: a document the probe could not read, a model
// that could not be asked, a spent budget and an answer that is not a verdict are errors, which wait for the next
// interval like every error (ADR-0098). Only a fail opens a reason, and nothing else changes. A probe cut short
// by the process stopping records nothing and is tried again. The log holds ids, the result and a fixed class,
// never the URL, the statement, the quote or the document.
func (w *premisePrompt) Work(ctx context.Context, job *river.Job[PremisePromptArgs]) error {
	if job.Args.Tenant != w.tenant {
		w.log.WarnContext(ctx, "a job names another tenant, so it was cancelled", "job", job.ID, "tenant", w.tenant)
		return river.JobCancel(errOtherTenant)
	}
	ref := registry.PremiseRef{Decision: job.Args.Decision, ID: job.Args.Premise}
	premise, due, err := w.due(ctx, w.db, w.tenant, ref)
	if err != nil {
		return reduce("read a premise", err)
	}
	outcome := ""
	switch {
	case !due || premise.Kind != registry.PremisePrompt:
		outcome = "not due"
	case premise.Sensitive:
		outcome = "sensitive"
	}
	if outcome != "" {
		w.log.InfoContext(ctx, "premise prompt skipped", "job", job.ID, "tenant", w.tenant, "decision", ref.Decision, "outcome", outcome)
		return nil
	}

	allowed := false
	if host, ok := premisecheck.Host(premise.URL); ok {
		if allowed, err = w.allowed(ctx, w.db, w.tenant, host); err != nil {
			return reduce("read the allowlist", err)
		}
	}
	ev, class := w.evaluate(ctx, premise, allowed)
	if err := ctx.Err(); err != nil {
		return reduce("probe a premise", err)
	}
	opened, err := w.record(ctx, w.db, w.tenant, ev)
	if err != nil {
		return reduce("record a premise evaluation", err)
	}
	w.log.InfoContext(ctx, "premise prompt probed", "job", job.ID, "tenant", w.tenant, "decision", ref.Decision,
		"result", ev.Result, "class", class, "reason_opened", opened)
	return nil
}

// evaluate fetches and judges one document and returns the evaluation to record, with the fixed word that says why
// it is an error. The digest is that of the bytes read, which the evaluation keeps instead of the body.
func (w *premisePrompt) evaluate(ctx context.Context, premise registry.Premise, allowed bool) (registry.Evaluation, string) {
	ev := registry.Evaluation{Ref: premise.Ref, Kind: registry.PremisePrompt, Result: proposals.PremiseError, URL: premise.URL}
	if !allowed {
		return ev, "host not allowed"
	}
	doc := w.fetch.Fetch(ctx, premise.URL)
	digest, digestOK := digestOf(doc.BodySHA256)
	if digestOK {
		ev.BodySHA256 = digest
	}
	if doc.Reason != "" {
		return ev, doc.Reason
	}
	// A pass or a fail is stored with a digest, which the probe sets for every body it read.
	if !digestOK {
		return ev, "no digest"
	}
	verdict, err := w.judge(ctx, w.tenant, premise.Statement,
		proposals.PremiseDocument{Body: doc.Body, MediaType: doc.MediaType, Charset: doc.Charset})
	switch {
	case errors.Is(err, llmgw.ErrBudget):
		return ev, "budget spent"
	case err != nil:
		return ev, "model unavailable"
	}
	ev.Result, ev.Quote, ev.Model = verdict.Result, verdict.Quote, verdict.Model
	if verdict.Model != "" {
		ev.PromptVersion = proposals.PremisePromptVersion
	}
	return ev, verdict.Class
}

// insertPremisePrompts queues the prompt probe jobs, as insertProbes does for the JSON ones.
func insertPremisePrompts(ctx context.Context, jobs []PremisePromptArgs) (int, error) {
	return insertJobs(ctx, jobs)
}
