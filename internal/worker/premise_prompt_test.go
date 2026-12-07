package worker

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/registry"
	"github.com/ipsofacto-io/ipso/pkg/premisecheck"
)

const (
	promptURL   = "https://Status.Example.com/eol"
	promptWords = "STATEMENT-" + canary
	promptQuote = "QUOTE-" + canary
	promptBody  = "BODY-" + canary
)

func TestTheSweepSendsEachKindToItsOwnJobAndHoldsBackWhatMayNotBeSent(t *testing.T) {
	refs := []registry.DueRef{
		{Ref: registry.PremiseRef{Decision: decisionA, ID: "json"}, Sensitive: true},
		{Ref: registry.PremiseRef{Decision: decisionA, ID: "prose"}, Prompt: true},
		{Ref: registry.PremiseRef{Decision: decisionA, ID: "secret-prose"}, Prompt: true, Sensitive: true},
	}
	for name, gateway := range map[string]bool{"with a gateway": true, "without a gateway": false} {
		t.Run(name, func(t *testing.T) {
			var jsonJobs []PremiseProbeArgs
			var prompts []PremisePromptArgs
			var logs bytes.Buffer
			w := &premiseSweep{
				tenant: tenantA, log: slog.New(slog.NewTextHandler(&logs, nil)),
				due: func(context.Context, *sql.DB, uuid.UUID) ([]registry.DueRef, int, error) { return refs, 0, nil },
				insert: func(_ context.Context, jobs []PremiseProbeArgs) (int, error) {
					jsonJobs = jobs
					return len(jobs), nil
				},
			}
			want, held := []PremisePromptArgs(nil), "prompt_skipped=2"
			if gateway {
				w.insertPrompts = func(_ context.Context, jobs []PremisePromptArgs) (int, error) {
					prompts = jobs
					return len(jobs), nil
				}
				want, held = []PremisePromptArgs{{Tenant: tenantA, Decision: decisionA, Premise: "prose"}}, "prompt_skipped=1"
			}
			if err := w.Work(t.Context(), sweepJobFor(tenantA)); err != nil {
				t.Fatal(err)
			}
			// A sensitive mark holds back what a model would read, and a JSON probe sends nothing to one.
			if !reflect.DeepEqual(jsonJobs, []PremiseProbeArgs{{Tenant: tenantA, Decision: decisionA, Premise: "json"}}) {
				t.Errorf("JSON jobs %+v", jsonJobs)
			}
			if !reflect.DeepEqual(prompts, want) {
				t.Errorf("prompt jobs %+v, want %+v", prompts, want)
			}
			if !strings.Contains(logs.String(), held) || !strings.Contains(logs.String(), "level=WARN") {
				t.Errorf("log %s", logs.String())
			}
		})
	}
}

type fetchFake struct {
	calls int
	doc   premisecheck.Document
}

func (f *fetchFake) Fetch(context.Context, string) premisecheck.Document {
	f.calls++
	return f.doc
}

// promptRig is a prompt worker whose registry calls, fetch and model are fakes that record what they were asked.
type promptRig struct {
	w        *premisePrompt
	fetch    *fetchFake
	premise  registry.Premise
	due      bool
	allowed  bool
	verdict  proposals.PremiseVerdict
	judgeErr error
	onJudge  func()
	judged   []string
	sent     []proposals.PremiseDocument
	recorded []registry.Evaluation
	logs     bytes.Buffer
}

func newPromptRig() *promptRig {
	r := &promptRig{
		fetch:   &fetchFake{doc: premisecheck.Document{Body: []byte(promptBody), BodySHA256: digest, MediaType: "text/html", Charset: "utf-8"}},
		due:     true,
		allowed: true,
		premise: registry.Premise{
			Ref:  registry.PremiseRef{Decision: decisionA, ID: "runtime-line"},
			Kind: registry.PremisePrompt, URL: promptURL, Statement: promptWords,
		},
		verdict: proposals.PremiseVerdict{Result: proposals.PremiseFail, Quote: promptQuote, Model: "model-1"},
	}
	r.w = &premisePrompt{
		tenant: tenantA, log: slog.New(slog.NewTextHandler(&r.logs, nil)), fetch: r.fetch,
		due: func(context.Context, *sql.DB, uuid.UUID, registry.PremiseRef) (registry.Premise, bool, error) {
			return r.premise, r.due, nil
		},
		allowed: func(context.Context, *sql.DB, uuid.UUID, string) (bool, error) { return r.allowed, nil },
		judge: func(_ context.Context, _ uuid.UUID, statement string, doc proposals.PremiseDocument) (proposals.PremiseVerdict, error) {
			r.judged = append(r.judged, statement)
			r.sent = append(r.sent, doc)
			if r.onJudge != nil {
				r.onJudge()
			}
			return r.verdict, r.judgeErr
		},
		record: func(_ context.Context, _ *sql.DB, _ uuid.UUID, ev registry.Evaluation) (bool, error) {
			r.recorded = append(r.recorded, ev)
			return ev.Result == proposals.PremiseFail, nil
		},
	}
	return r
}

func promptJobFor(tenant uuid.UUID) *river.Job[PremisePromptArgs] {
	return &river.Job[PremisePromptArgs]{
		JobRow: &rivertype.JobRow{ID: 10},
		Args:   PremisePromptArgs{Tenant: tenant, Decision: decisionA, Premise: "runtime-line"},
	}
}

// one runs the job and returns the one evaluation it recorded.
func (r *promptRig) one(t *testing.T) registry.Evaluation {
	t.Helper()
	if err := r.w.Work(t.Context(), promptJobFor(tenantA)); err != nil {
		t.Fatal(err)
	}
	if len(r.recorded) != 1 {
		t.Fatalf("recorded %d evaluations, want one", len(r.recorded))
	}
	for _, secret := range []string{promptWords, promptQuote, promptBody, "example.com", "Example.com"} {
		if strings.Contains(r.logs.String(), secret) {
			t.Errorf("the log holds %q: %s", secret, r.logs.String())
		}
	}
	return r.recorded[0]
}

func TestAFailIsRecordedWithItsQuoteDigestModelAndPromptVersion(t *testing.T) {
	r := newPromptRig()
	ev := r.one(t)
	if ev.Kind != registry.PremisePrompt || ev.Result != proposals.PremiseFail || ev.Quote != promptQuote || ev.Model != "model-1" ||
		ev.PromptVersion != proposals.PremisePromptVersion || len(ev.BodySHA256) != 32 || ev.URL != promptURL {
		t.Errorf("evaluation %+v", ev)
	}
	if ev.Pointer != "" || ev.Expected != nil || ev.Observed != nil {
		t.Errorf("a prompt evaluation holds a comparison: %+v", ev)
	}
	if !slices.Equal(r.judged, []string{promptWords}) || string(r.sent[0].Body) != promptBody || r.sent[0].MediaType != "text/html" {
		t.Errorf("judged %v with %+v", r.judged, r.sent)
	}
}

func TestAPromptHostThatIsNotAllowedIsAnErrorWithoutARequestOrAModel(t *testing.T) {
	r := newPromptRig()
	r.allowed = false
	ev := r.one(t)
	if ev.Result != proposals.PremiseError || ev.BodySHA256 != nil || r.fetch.calls != 0 || len(r.judged) != 0 {
		t.Errorf("evaluation %+v, fetched %d, judged %d", ev, r.fetch.calls, len(r.judged))
	}
}

func TestADocumentTheProbeRefusesIsAnErrorThatNeverReachesTheModel(t *testing.T) {
	r := newPromptRig()
	r.fetch.doc = premisecheck.Document{BodySHA256: digest, Reason: "status"}
	ev := r.one(t)
	if ev.Result != proposals.PremiseError || len(ev.BodySHA256) != 32 || ev.Model != "" || ev.PromptVersion != "" || len(r.judged) != 0 {
		t.Errorf("evaluation %+v, judged %d", ev, len(r.judged))
	}
}

func TestAModelThatCannotAnswerAndASpentBudgetAreRecordedAsErrors(t *testing.T) {
	for name, failure := range map[string]error{"budget": llmgw.ErrBudget, "unavailable": errors.New(canary)} {
		t.Run(name, func(t *testing.T) {
			r := newPromptRig()
			r.verdict, r.judgeErr = proposals.PremiseVerdict{Result: proposals.PremiseError}, failure
			ev := r.one(t)
			if ev.Result != proposals.PremiseError || ev.Quote != "" || ev.Model != "" || ev.PromptVersion != "" || len(ev.BodySHA256) != 32 {
				t.Errorf("evaluation %+v", ev)
			}
		})
	}
}

func TestAnAnswerThatIsNotAVerdictKeepsTheModelAndNoQuote(t *testing.T) {
	r := newPromptRig()
	r.verdict = proposals.PremiseVerdict{Result: proposals.PremiseError, Class: "ungrounded", Model: "model-1"}
	ev := r.one(t)
	if ev.Result != proposals.PremiseError || ev.Quote != "" || ev.Model != "model-1" || ev.PromptVersion != proposals.PremisePromptVersion {
		t.Errorf("evaluation %+v", ev)
	}
	if !strings.Contains(r.logs.String(), "class=ungrounded") {
		t.Errorf("log %s", r.logs.String())
	}
}

func TestAPromptJobThatMayNotRunReadsAndWritesNothing(t *testing.T) {
	cases := map[string]func(*promptRig){
		"not due":              func(r *promptRig) { r.due = false },
		"now a JSON premise":   func(r *promptRig) { r.premise.Kind = registry.PremiseJSON },
		"a sensitive decision": func(r *promptRig) { r.premise.Sensitive = true },
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			r := newPromptRig()
			arrange(r)
			if err := r.w.Work(t.Context(), promptJobFor(tenantA)); err != nil {
				t.Fatal(err)
			}
			if r.fetch.calls != 0 || len(r.judged) != 0 || len(r.recorded) != 0 {
				t.Errorf("fetched %d, judged %d, recorded %d", r.fetch.calls, len(r.judged), len(r.recorded))
			}
		})
	}
}

func TestAPromptJobForAnotherTenantIsCancelled(t *testing.T) {
	r := newPromptRig()
	err := r.w.Work(t.Context(), promptJobFor(tenantB))
	var cancelled *river.JobCancelError
	if !errors.As(err, &cancelled) || r.fetch.calls != 0 || len(r.recorded) != 0 {
		t.Fatalf("err = %v, fetched %d, recorded %d", err, r.fetch.calls, len(r.recorded))
	}
}

func TestAProbeCutShortRecordsNothingAndIsTriedAgain(t *testing.T) {
	r := newPromptRig()
	ctx, cancel := context.WithCancel(t.Context())
	r.onJudge = cancel
	r.judgeErr = context.Canceled
	err := r.w.Work(ctx, promptJobFor(tenantA))
	if err == nil || len(r.recorded) != 0 {
		t.Fatalf("err = %v, recorded %d", err, len(r.recorded))
	}
}

// The JSON probe job has no comparison to make for a prompt premise.
func TestTheJSONProbeLeavesAPromptPremiseAlone(t *testing.T) {
	r := newProbeRig()
	r.premise.Kind, r.allowed = registry.PremisePrompt, true
	if err := r.w.Work(t.Context(), probeJobFor(tenantA)); err != nil {
		t.Fatal(err)
	}
	if r.probe.calls != 0 || len(r.recorded) != 0 {
		t.Errorf("probed %d, recorded %d", r.probe.calls, len(r.recorded))
	}
}
