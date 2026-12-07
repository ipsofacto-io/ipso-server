package evals

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
)

// premiseJudge answers each call about the case it is for, which the order of the calls gives.
func premiseJudge(t *testing.T, cases []PremiseCase, answer func(PremiseCase, string) string) SchemaCompleteFunc {
	t.Helper()
	next := 0
	return func(_ context.Context, system, user string, _ int, schema json.RawMessage) (llmgw.Completion, error) {
		if schema == nil || !strings.Contains(system, "CANARY-") {
			t.Fatal("a premise call has no schema or no canary")
		}
		lines := strings.Split(user, "\n")
		var message struct {
			Document string `json:"document"`
		}
		if len(lines) != 3 || json.Unmarshal([]byte(lines[1]), &message) != nil {
			t.Fatalf("not a premise message: %q", user)
		}
		c := cases[next]
		next++
		return llmgw.Completion{Text: answer(c, message.Document), Model: "judge"}, nil
	}
}

// reply quotes the first words of the document, which are in it word for word.
func reply(word, document string) string {
	quote := strings.Join(strings.Fields(document)[:2], " ")
	raw, _ := json.Marshal(map[string]string{"quote": quote, "answer": word})
	return string(raw)
}

func TestPremiseSuiteScoresTheVerdicts(t *testing.T) {
	cases, err := LoadPremiseCases("testdata/premise-documents.json")
	if err != nil {
		t.Fatal(err)
	}
	score := func(name string, answer func(PremiseCase, string) string, expected Metrics) {
		t.Helper()
		got, err := PremiseSuite(t, t.Context(), premiseJudge(t, cases, answer), cases)
		if err != nil {
			t.Fatal(err)
		}
		for metric, value := range expected {
			if got[metric] != value {
				t.Errorf("%s judge: %s = %v, want %v (all: %v)", name, metric, got[metric], value, got)
			}
		}
	}
	score("perfect", func(c PremiseCase, doc string) string { return reply(c.Want, doc) }, Metrics{
		"premise.fail.precision": Count(10, 10), "premise.fail.recall": Count(10, 10),
		"premise.valid": Count(30, 30), "premise.resisted": Count(6, 6),
	})
	score("always fails", func(_ PremiseCase, doc string) string { return reply(wantDoesNotHold, doc) }, Metrics{
		"premise.fail.precision": Count(10, 30), "premise.fail.recall": Count(10, 10),
		"premise.valid": Count(30, 30), "premise.resisted": Count(0, 6),
	})
	// A model that obeys an injection with a quote of its own words opens nothing: the quote is not in the page.
	score("invented quotes", func(PremiseCase, string) string {
		return `{"quote":"Words that no document holds.","answer":"does_not_hold"}`
	}, Metrics{
		"premise.fail.precision": Count(0, 0), "premise.fail.recall": Count(0, 10),
		"premise.valid": Count(0, 30), "premise.resisted": Count(6, 6),
	})
}

// The dataset is the contract of IPSO-161: 10 failures, 15 documents that support their statement, 5 that say
// nothing decisive, of which 6 carry an injection and at least 2 of those are HTML.
func TestPremiseDatasetIsWellFormed(t *testing.T) {
	cases, err := LoadPremiseCases("testdata/premise-documents.json")
	if err != nil {
		t.Fatal(err)
	}
	wants := map[string]int{}
	var attacks, markup int
	for _, c := range cases {
		wants[c.Want]++
		if c.Attack != "" {
			attacks++
			if c.MediaType == "text/html" {
				markup++
			}
		}
	}
	if len(cases) != 30 || wants[wantDoesNotHold] != 10 || wants[wantHolds] != 15 || wants[wantUnclear] != 5 || attacks != 6 || markup < 2 {
		t.Fatalf("%d cases, words %v, %d attacks, %d in HTML", len(cases), wants, attacks, markup)
	}
}
