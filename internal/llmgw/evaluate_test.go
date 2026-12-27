package llmgw

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso/pkg/llmcheck"
	"github.com/ipsofacto-io/ipso/pkg/mcptools"
)

func TestEvaluateCheckVerifiesGroundedQuote(t *testing.T) {
	fixtures := []llmcheck.Fixture{
		{ID: "restricted", Expect: "allow", Input: `{"cidr":"10.0.0.0/8"}`},
		{ID: "open", Expect: "deny", Input: `{"cidr":"0.0.0.0/0"}`},
	}

	t.Run("grounded quote fails check cleanly", func(t *testing.T) {
		complete := func(_ context.Context, _, _ string, _ int) (Completion, error) {
			return Completion{
				Model: "mistral-large-eu",
				Text:  `{"verdict":"fail","findings":[{"quote":"\"cidr\": \"0.0.0.0/0\"","message":"open egress"}]}`,
			}, nil
		}
		out, err := EvaluateCheck(t.Context(), complete, EvalRequest{
			Slug:          "deny-egress",
			Target:        "json-snapshot",
			Rubric:        "Deny unrestricted egress 0.0.0.0/0 on production firewalls.",
			Fixtures:      fixtures,
			RedactedInput: `{"rule":"egress","cidr": "0.0.0.0/0"}`,
		})
		if err != nil {
			t.Fatal(err)
		}
		if out.Verdict != "fail" || len(out.Findings) != 1 || out.ModelID != "mistral-large-eu" {
			t.Fatalf("unexpected eval response: %+v", out)
		}
	})

	t.Run("hallucinated quote turns into fail-closed error", func(t *testing.T) {
		complete := func(_ context.Context, _, _ string, _ int) (Completion, error) {
			return Completion{
				Model: "mistral-large-eu",
				Text:  `{"verdict":"fail","findings":[{"quote":"not-in-input","message":"bad"}]}`,
			}, nil
		}
		out, err := EvaluateCheck(t.Context(), complete, EvalRequest{
			Slug:          "deny-egress",
			Target:        "json-snapshot",
			Rubric:        "Deny unrestricted egress 0.0.0.0/0 on production firewalls.",
			Fixtures:      fixtures,
			RedactedInput: `{"rule":"egress","cidr": "10.0.0.0/8"}`,
		})
		if err != nil {
			t.Fatal(err)
		}
		if out.Verdict != "error" {
			t.Fatalf("expected fail-closed error on ungrounded quote, got %q", out.Verdict)
		}
	})
}

// quoter is a provider whose model finds a violation and quotes the evaluated text exactly as it read it.
type quoter struct{}

func (quoter) RoundTrip(req *http.Request) (*http.Response, error) {
	var body struct {
		Messages []struct{ Content string }
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		return nil, err
	}
	_, text, _ := strings.Cut(body.Messages[len(body.Messages)-1].Content, "<evaluated_artifact>\n")
	text, _, _ = strings.Cut(text, "\n</evaluated_artifact>")
	verdict, err := json.Marshal(map[string]any{"verdict": "fail", "findings": []map[string]string{{"quote": text, "message": "names a credential"}}})
	if err != nil {
		return nil, err
	}
	answer, err := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": string(verdict)}}}})
	if err != nil {
		return nil, err
	}
	return reply(http.StatusOK, string(answer)), nil
}

// The gateway redacts the prompt again. If it did so in another way than the text the quotes are looked up in,
// every quote over such a line would end as an error.
func TestEvaluateCheckAcceptsAQuoteOfWhatTheModelRead(t *testing.T) {
	setKeys(t)
	for line, want := range map[string]string{
		"password: fake":                  "password: [REDACTED_SECRET]",
		"password: [REDACTED_SECRET]":     "password: [REDACTED_SECRET]", // as the CLI sends it
		"DB_PASSWORD=fake":                "DB_PASSWORD=[REDACTED_SECRET]",
		"password: ${DB_PASSWORD}":        "password: ${DB_PASSWORD}",
		`token := os.Getenv("API_TOKEN")`: `token := os.Getenv("API_TOKEN")`,
		"token: string":                   "token: string",
	} {
		t.Run(line, func(t *testing.T) {
			g, err := New(only("mistral"), &memLedger{tokens: map[uuid.UUID]int64{}}, &http.Client{Transport: quoter{}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			out, err := EvaluateCheck(t.Context(), g.For(tenantA), EvalRequest{
				Slug: "no-credentials", Target: "text", Rubric: "Deny a credential in a file.", RedactedInput: line,
			})
			if err != nil {
				t.Fatal(err)
			}
			if out.Verdict != "fail" || len(out.Findings) != 1 || out.Findings[0].Quote != want {
				t.Fatalf("verdict %q %+v (%s), want a fail that quotes %q", out.Verdict, out.Findings, out.Summary, want)
			}
		})
	}
}

func TestAnalyzeVerifiabilityRedactsTheDraftBeforeItIsEncoded(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	g, _ := newGateway(t, only("mistral"), p)
	draft := mcptools.VerifiabilityInput{
		Title: "Rotate the database password", Statement: `No file holds "password": "fake".`, Context: "The old file had this line:\nDB_PASSWORD=fake\nAsk jane.doe@example.com.",
		Repo: "https://deploy:fake@git.example.com/app", Env: "prod\nAPI_TOKEN=fake",
	}
	if _, err := AnalyzeVerifiability(t.Context(), tenantA, g.For(tenantA), draft); err != nil {
		t.Fatal(err)
	}
	var read mcptools.VerifiabilityInput
	if err := json.Unmarshal([]byte(p.requests[0].user()), &read); err != nil {
		t.Fatalf("the model read %q: %v", p.requests[0].user(), err)
	}
	if want := (mcptools.VerifiabilityInput{
		Title: draft.Title, Statement: `No file holds "password": "[REDACTED_SECRET]".`, Context: "The old file had this line:\nDB_PASSWORD=[REDACTED_SECRET]\nAsk [REDACTED_EMAIL].",
		Repo: "https://[REDACTED_CREDENTIALS]@git.example.com/app", Env: "prod\nAPI_TOKEN=[REDACTED_SECRET]",
	}); read != want {
		t.Fatalf("the model read %+v, want %+v", read, want)
	}
}

func TestAnalyzeVerifiabilityDeterministicFallback(t *testing.T) {
	ambiguous, err := AnalyzeVerifiability(t.Context(), uuid.Nil, nil, mcptools.VerifiabilityInput{
		Title:     "Firewall egress hygiene",
		Statement: "Services should try to restrict outbound firewall egress where appropriate.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ambiguous.Classification != "ambiguous" || len(ambiguous.Suggestions) == 0 || !strings.Contains(ambiguous.Suggestions[0], "MUST") {
		t.Fatalf("expected ambiguous diagnosis with rewrite suggestion, got %+v", ambiguous)
	}

	verifiable, err := AnalyzeVerifiability(t.Context(), uuid.Nil, nil, mcptools.VerifiabilityInput{
		Title:     "Block unrestricted firewall egress",
		Statement: "Production firewall egress rules must never allow 0.0.0.0/0.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if verifiable.Classification != "verifiable" || len(verifiable.CandidateChecks) < 2 {
		t.Fatalf("expected verifiable diagnosis with candidate checks, got %+v", verifiable)
	}

	t.Run("ErrBudget is propagated rather than swallowed by deterministic fallback", func(t *testing.T) {
		tenant := uuid.MustParse("00000000-0000-4000-8000-00000000000a")
		overBudget := func(_ context.Context, _, _ string, _ int) (Completion, error) {
			return Completion{}, ErrBudget
		}
		_, err := AnalyzeVerifiability(t.Context(), tenant, overBudget, mcptools.VerifiabilityInput{
			Title:     "Block unrestricted firewall egress",
			Statement: "Production firewall egress rules must never allow 0.0.0.0/0.",
		})
		if err != ErrBudget {
			t.Fatalf("expected ErrBudget, got %v", err)
		}
	})

	t.Run("invalid LLM candidate check spec is stripped before returning", func(t *testing.T) {
		tenant := uuid.MustParse("00000000-0000-4000-8000-00000000000a")
		badSpecLLM := func(_ context.Context, _, _ string, _ int) (Completion, error) {
			return Completion{
				Model: "mistral-large-eu",
				Text:  `{"classification":"verifiable","summary":"clear","suggestions":[],"candidate_premises":[],"candidate_checks":[{"engine":"llm","target":"json-snapshot","mode":"block","llm_spec":"{\"version\":1,\"target\":\"json-snapshot\",\"rubric\":\"missing fixtures for block\"}"}]}`,
			}, nil
		}
		out, err := AnalyzeVerifiability(t.Context(), tenant, badSpecLLM, mcptools.VerifiabilityInput{
			Title:     "Block unrestricted firewall egress",
			Statement: "Production firewall egress rules must never allow 0.0.0.0/0.",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.CandidateChecks) != 1 || out.CandidateChecks[0].LLMSpec != "" {
			t.Fatalf("expected unvalidated block llm_spec stripped, got %+v", out.CandidateChecks)
		}
	})
}
