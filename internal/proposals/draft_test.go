package proposals

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEligibleForCheckDrafting(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "no checks field",
			body: `{"title":"Encrypt EBS volumes","statement":"Every EBS volume must be encrypted."}`,
			want: true,
		},
		{
			name: "empty checks array",
			body: `{"title":"Encrypt EBS volumes","statement":"Every EBS volume must be encrypted.","checks":[]}`,
			want: true,
		},
		{
			name: "only llm-advisory check is eligible",
			body: `{"title":"Use clear naming","statement":"Name tables consistently.","checks":[{"engine":"llm-advisory","target":"diff"}]}`,
			want: true,
		},
		{
			name: "deterministic opa check skips",
			body: `{"title":"Encrypt EBS volumes","statement":"Every EBS volume must be encrypted.","checks":[{"engine":"opa","target":"terraform-plan","ref":"ipso:aws/ebs-encrypted"}]}`,
			want: false,
		},
		{
			name: "mixed advisory and semgrep check skips",
			body: `{"title":"Use slog","statement":"Use log/slog.","checks":[{"engine":"llm-advisory"},{"engine":"semgrep","ref":"ipso:go/use-slog"}]}`,
			want: false,
		},
		{
			name: "engine llm check skips",
			body: `{"title":"Firewall","statement":"Deny egress.","checks":[{"engine":"llm","target":"json-snapshot","ref":".ipso/checks/fw.llm.json"}]}`,
			want: false,
		},
		{
			name: "sensitive boolean skips",
			body: `{"title":"Secret rotation","statement":"Rotate keys.","sensitive":true,"checks":[]}`,
			want: false,
		},
		{
			name: "sensitive tag skips",
			body: `{"title":"Secret rotation","statement":"Rotate keys.","tags":["security","sensitive"],"checks":[]}`,
			want: false,
		},
		{
			name: "missing title skips",
			body: `{"title":"   ","statement":"Something."}`,
			want: false,
		},
		{
			name: "invalid json skips",
			body: `{bad`,
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			title, _, ok := EligibleForCheckDrafting(json.RawMessage(tc.body))
			if ok != tc.want {
				t.Fatalf("ok = %v, want %v", ok, tc.want)
			}
			if tc.want && title == "" {
				t.Fatal("expected non-empty title")
			}
		})
	}
}

func TestEligibleForCheckDraftingRedactsAndBoundsText(t *testing.T) {
	long := strings.Repeat("a", maxDecisionRunes+500)
	raw, err := json.Marshal(map[string]any{
		"title":     "Contact alice@example.test or @bob",
		"statement": long,
	})
	if err != nil {
		t.Fatal(err)
	}
	title, statement, ok := EligibleForCheckDrafting(raw)
	if !ok {
		t.Fatal("expected eligible")
	}
	if strings.Contains(title, "alice@example.test") || strings.Contains(title, "@bob") {
		t.Fatalf("title not redacted: %q", title)
	}
	if got := utf8.RuneCountInString(title) + utf8.RuneCountInString(statement); got > maxDecisionRunes {
		t.Fatalf("combined runes = %d, want <= %d", got, maxDecisionRunes)
	}
}
