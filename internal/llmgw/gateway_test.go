package llmgw

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

var tenantA = uuid.MustParse("00000000-0000-4000-8000-00000000000a")

// sent is one request the fake provider saw.
type sent struct {
	url    string
	header http.Header
	body   map[string]any
	// timeout is how long the call had left when the provider received it.
	timeout time.Duration
}

// user is the user message the model read.
func (s sent) user() string {
	messages, _ := s.body["messages"].([]any)
	if len(messages) == 0 {
		return ""
	}
	last, _ := messages[len(messages)-1].(map[string]any)
	text, _ := last["content"].(string)
	return text
}

// provider answers every request with the next response in line, and records what it was sent.
// It stands in for the network, so the URL it records is the one the gateway chose.
type provider struct {
	mu        sync.Mutex
	requests  []sent
	responses []*http.Response
	fail      error
}

func (p *provider) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, _ := io.ReadAll(req.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	var timeout time.Duration
	if deadline, ok := req.Context().Deadline(); ok {
		timeout = time.Until(deadline)
	}
	p.requests = append(p.requests, sent{url: req.URL.String(), header: req.Header.Clone(), body: body, timeout: timeout})
	if p.fail != nil {
		return nil, p.fail
	}
	if len(p.responses) == 0 {
		return reply(http.StatusInternalServerError, `{}`), nil
	}
	resp := p.responses[0]
	p.responses = p.responses[1:]
	resp.Request = req
	return resp, nil
}

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

const (
	chatOK     = `{"model":"served-model","choices":[{"message":{"role":"assistant","content":"{\"candidates\":[]}"}}],"usage":{"prompt_tokens":40,"completion_tokens":10}}`
	converseOK = `{"output":{"message":{"role":"assistant","content":[{"text":"{\"candidates\":"},{"text":"[]}"}]}},"stopReason":"end_turn","usage":{"inputTokens":30,"outputTokens":5}}`
)

// memLedger is an in-memory Ledger.
type memLedger struct {
	mu     sync.Mutex
	tokens map[uuid.UUID]int64
}

func (l *memLedger) Reserve(_ context.Context, tenant uuid.UUID, _ time.Time, tokens, limit int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tokens[tenant]+tokens > limit {
		return ErrBudget
	}
	l.tokens[tenant] += tokens
	return nil
}

func (l *memLedger) Settle(_ context.Context, tenant uuid.UUID, _ time.Time, delta int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tokens[tenant] = max(l.tokens[tenant]+delta, 0)
	return nil
}

func newGateway(t *testing.T, cfg Config, p *provider) (*Gateway, *memLedger) {
	t.Helper()
	setKeys(t)
	ledger := &memLedger{tokens: map[uuid.UUID]int64{}}
	g, err := New(cfg, ledger, &http.Client{Transport: p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g, ledger
}

func only(names ...string) Config {
	cfg := baseConfig()
	cfg.Default = names
	cfg.MonthlyTokens = 100000
	return cfg
}

func TestRoutesToMistral(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	g, ledger := newGateway(t, only("mistral"), p)
	answer, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "sys", User: "usr", MaxTokens: 100})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Text != `{"candidates":[]}` || answer.Model != "served-model" || answer.Route != "mistral" {
		t.Fatalf("answer = %+v", answer)
	}
	got := p.requests[0]
	if got.url != "https://api.mistral.ai/v1/chat/completions" || got.header.Get("Authorization") != "Bearer synthetic-ipso_llm_mistral" {
		t.Fatalf("request = %s %v", got.url, got.header)
	}
	messages := got.body["messages"].([]any)
	if got.body["model"] != "mistral-medium-2508" || len(messages) != 2 || got.body["temperature"] != float64(0) || got.body["max_tokens"] != float64(100) ||
		got.body["response_format"].(map[string]any)["type"] != "json_object" {
		t.Fatalf("body = %v", got.body)
	}
	if ledger.tokens[tenantA] != 50 {
		t.Fatalf("charged %d tokens, want the 50 the provider reported", ledger.tokens[tenantA])
	}
}

func TestSendsTheCallersSchema(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"fits":{"type":"boolean"}},"required":["fits"],"additionalProperties":false}`)
	p := &provider{responses: []*http.Response{reply(200, chatOK), reply(200, converseOK)}}
	g, _ := newGateway(t, only("mistral"), p)
	if _, err := g.ForSchema(tenantA)(t.Context(), "sys", "usr", 16, schema); err != nil {
		t.Fatal(err)
	}
	format := p.requests[0].body["response_format"].(map[string]any)
	spec, _ := format["json_schema"].(map[string]any)
	var want any
	_ = json.Unmarshal(schema, &want)
	if format["type"] != "json_schema" || spec["name"] != "answer" || spec["strict"] != true || !reflect.DeepEqual(spec["schema"], want) {
		t.Fatalf("response_format = %v", format)
	}

	// Converse takes no schema, so the request is the one without it.
	g, _ = newGateway(t, only("bedrock-eu"), p)
	if _, err := g.ForSchema(tenantA)(t.Context(), "sys", "usr", 16, schema); err != nil {
		t.Fatal(err)
	}
	if body := p.requests[1].body; body["response_format"] != nil || body["inferenceConfig"] == nil {
		t.Fatalf("body = %v", body)
	}
}

func TestRoutesToBedrockEU(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, converseOK)}}
	g, ledger := newGateway(t, only("bedrock-eu"), p)
	answer, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "sys", User: "usr"})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Text != `{"candidates":[]}` || answer.Model != bedrockRoute.Model || answer.Route != "bedrock-eu" {
		t.Fatalf("answer = %+v", answer)
	}
	got := p.requests[0]
	if got.url != "https://bedrock-runtime.eu-central-1.amazonaws.com/model/eu.anthropic.claude-sonnet-4-5-20250929-v1:0/converse" {
		t.Fatalf("url = %s", got.url)
	}
	if got.header.Get("Authorization") != "Bearer synthetic-ipso_llm_bedrock" {
		t.Fatalf("header = %v", got.header)
	}
	if _, ok := got.body["system"].([]any); !ok || got.body["inferenceConfig"].(map[string]any)["maxTokens"] != float64(defaultMaxTokens) {
		t.Fatalf("body = %v", got.body)
	}
	if ledger.tokens[tenantA] != 35 {
		t.Fatalf("charged %d tokens, want 35", ledger.tokens[tenantA])
	}
}

func TestRoutesToAzureEU(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	g, _ := newGateway(t, only("azure-eu"), p)
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "sys", User: "usr"}); err != nil {
		t.Fatal(err)
	}
	got := p.requests[0]
	if got.url != "https://ipso-eu.openai.azure.com/openai/v1/chat/completions" || got.header.Get("api-key") != "synthetic-ipso_llm_azure" || got.header.Get("Authorization") != "" {
		t.Fatalf("request = %s %v", got.url, got.header)
	}
	if got.body["model"] != "gpt-4-1-mini" {
		t.Fatalf("body = %v", got.body)
	}
}

func TestBudgetIsEnforcedBeforeAnythingIsSent(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	cfg := only("mistral")
	cfg.MonthlyTokens = 1000
	g, ledger := newGateway(t, cfg, p)

	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u", MaxTokens: 2000}); !errors.Is(err, ErrBudget) {
		t.Fatalf("err = %v, want ErrBudget", err)
	}
	ledger.tokens[tenantA] = 990
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u", MaxTokens: 20}); !errors.Is(err, ErrBudget) {
		t.Fatalf("err = %v, want ErrBudget", err)
	}
	if len(p.requests) != 0 {
		t.Fatalf("%d requests left the server over budget", len(p.requests))
	}
}

func TestBudgetIsPerTenant(t *testing.T) {
	tenantB := uuid.MustParse("00000000-0000-4000-8000-00000000000b")
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	cfg := only("mistral")
	cfg.MonthlyTokens = 1000
	cfg.Tenants = map[string]Tenant{tenantB.String(): {MonthlyTokens: 5000}}
	g, ledger := newGateway(t, cfg, p)
	ledger.tokens[tenantA] = 1000
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u", MaxTokens: 10}); !errors.Is(err, ErrBudget) {
		t.Fatalf("tenant A err = %v, want ErrBudget", err)
	}
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantB, System: "s", User: "u", MaxTokens: 2000}); err != nil {
		t.Fatalf("tenant B err = %v", err)
	}
}

func TestRedactionHappensBeforeAnyProviderCall(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	cfg := only("mistral")
	cfg.Redact = []string{`\bACME-[0-9]{6}\b`}
	g, _ := newGateway(t, cfg, p)
	// Repeated words, so that a secret scanner does not read these fakes as credentials.
	fake := strings.Repeat("fake", 6)
	secrets := []string{
		"AKIA" + strings.Repeat("FAKE", 4),
		"ghp_" + fake,
		"github_pat_" + fake,
		"xoxb-" + fake,
		"sk-" + fake,
		"eyJ" + fake + "." + fake + "." + fake,
		"Bearer " + fake,
		"api_key=" + fake,
		"password=" + fake,
		"postgres://app:" + fake + "@db.example/ipso",
		"jane.doe@example.com",
		"-----BEGIN RSA " + "PRIVATE KEY-----\n" + strings.Repeat("fake", 16) + "\n-----END RSA " + "PRIVATE KEY-----",
		"ACME-123456",
	}
	_, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "keep ACME-123456", User: "keep this " + strings.Join(secrets, " and ") + " keep that"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(p.requests[0].body)
	for _, secret := range append(secrets, "fake", "FAKE") {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("%q reached the provider", secret)
		}
	}
	if user := p.requests[0].user(); !strings.HasPrefix(user, "keep this ") || !strings.HasSuffix(user, " and [REDACTED] keep that") {
		t.Errorf("user = %q, want the text around the secrets and the marker of the operator's pattern", user)
	}
}

// The model reads the name of a secret and never its value, so it can still say what is wrong with a line.
func TestPromptsHoldNoValueOfASecret(t *testing.T) {
	// Repeated words, so that a secret scanner does not read these fakes as credentials.
	fake := strings.Repeat("fake", 6)
	for _, tc := range []struct{ name, text, want string }{
		{"name with a prefix", "DB_PASSWORD=fake", "DB_PASSWORD=[REDACTED_SECRET]"},
		{"AWS secret key", "aws_secret_access_key = " + fake, "aws_secret_access_key = [REDACTED_SECRET]"},
		{"client secret", "client_secret=fake", "client_secret=[REDACTED_SECRET]"},
		{"storage account key", "AccountName=app;AccountKey=" + fake + "==", "AccountName=app;AccountKey=[REDACTED_SECRET]"},
		{"name in quotes", `{"password": "fake"}`, `{"password": "[REDACTED_SECRET]"}`},
		{"name in quotes on the next line", "secret:\n  \"password\": \"fake\"", "secret:\n  \"password\": \"[REDACTED_SECRET]\""},
		{"assignment in Go", `password := "fake"`, `password := "[REDACTED_SECRET]"`},
		{"text in three quotes", `password = """fake"""`, `password = """[REDACTED_SECRET]"""`},
		{"value with a quote inside", "DB_PASSWORD=fa'ke", "DB_PASSWORD=[REDACTED_SECRET]"},
		{"value that starts with an exclamation mark", "password: !fakefake", "password: [REDACTED_SECRET]"},
		{"Kubernetes variable", "- name: DB_PASSWORD\n  value: fake", "- name: DB_PASSWORD\n  value: [REDACTED_SECRET]"},
		{"GitLab token", "glpat-" + fake, "[REDACTED_SECRET]"},
		{"session token of the CLI", "ipsocli_" + fake, "[REDACTED_SECRET]"},
		{"short bearer token", "Authorization: Bearer fake", "Authorization: Bearer [REDACTED_SECRET]"},
		{"URL without a user name", "redis://:fake@cache:6379", "redis://[REDACTED_CREDENTIALS]@cache:6379"},
		{"encrypted private key cut off", "-----BEGIN RSA PRIVATE " + "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FAKE\n\n" + strings.Repeat("fake", 16) + "\n" + strings.Repeat("fake", 16), "[REDACTED_PRIVATE_KEY]"},
		{"private key around code", "# -----BEGIN PRIVATE " + "KEY-----\nrun(admin)\n" + strings.Repeat("fake", 16) + "\n# -----END PRIVATE " + "KEY-----", "# -----BEGIN PRIVATE " + "KEY-----\nrun(admin)\n[REDACTED_PRIVATE_KEY]\n# -----END PRIVATE " + "KEY-----"},
		{"option of a command", "app --db-password fake --port 5432", "app --db-password [REDACTED_SECRET] --port 5432"},
		{"variable of a Dockerfile", "ENV DB_PASSWORD fake", "ENV DB_PASSWORD [REDACTED_SECRET]"},
		{"XML", "<password>fake</password>", "<password>[REDACTED_SECRET]</password>"},
		{"cookie", "Cookie: session=fake; Path=/", "Cookie: session=[REDACTED_SECRET]; Path=/"},
		{"doubled quotes", `""password"":""fake""`, `""password"":""[REDACTED_SECRET]""`},
		{"value in braces", "ENV password={fake2026}", "ENV password=[REDACTED_SECRET]}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := asRead(t, tc.text); got != tc.want {
				t.Fatalf("the model read %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPromptsKeepOrdinaryText(t *testing.T) {
	for _, text := range []string{
		"Send the password reset link by email.",
		"Each client has its own token bucket.",
		"DB_PASSWORD=${DB_PASSWORD}",
		"password: ${DB_PASSWORD}",
		"password: !Ref DatabasePassword",
		`token := os.Getenv("API_TOKEN")`,
		"token: string",
		"secret: vault:db/creds",
		"We decided to use PostgreSQL 18 for the registry, see section 2.3.",
	} {
		if got := asRead(t, text); got != text {
			t.Errorf("the model read %q, want %q", got, text)
		}
	}
}

// asRead sends text to a model and returns it as the model read it.
func asRead(t *testing.T, text string) string {
	t.Helper()
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	g, _ := newGateway(t, only("mistral"), p)
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: text}); err != nil {
		t.Fatal(err)
	}
	return p.requests[0].user()
}

// A marker can be longer or shorter than what it replaces. Neither lets a prompt past the limit, and a prompt
// that is too long to begin with costs no redaction.
func TestAPromptOverTheLimitIsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"before redaction": "-----BEGIN PRIVATE " + "KEY-----" + strings.Repeat("\nfake", maxPromptBytes/5) + "\n-----END PRIVATE " + "KEY-----",
		"after redaction":  strings.Repeat("pwd=fa\n", maxPromptBytes/20),
	} {
		t.Run(name, func(t *testing.T) {
			p := &provider{responses: []*http.Response{reply(200, chatOK)}}
			g, ledger := newGateway(t, only("mistral"), p)
			_, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: text})
			if err == nil || !strings.Contains(err.Error(), "256 KiB") || len(p.requests) != 0 || ledger.tokens[tenantA] != 0 {
				t.Fatalf("err %v after %d requests and %d tokens", err, len(p.requests), ledger.tokens[tenantA])
			}
		})
	}
}

func TestFailoverOnAnOutage(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(503, `{"error":"echo of the prompt"}`), reply(200, converseOK)}}
	g, _ := newGateway(t, only("mistral", "bedrock-eu"), p)
	answer, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"})
	if err != nil {
		t.Fatal(err)
	}
	if answer.Route != "bedrock-eu" || len(p.requests) != 2 {
		t.Fatalf("answer %+v after %d requests", answer, len(p.requests))
	}
}

// A caller can take its permission back while a route is failing, so it is asked again before the next one.
func TestAllowedIsAskedBeforeEveryRoute(t *testing.T) {
	refused := errors.New("turned off")
	for _, tc := range []struct{ allowed, sent int }{{0, 0}, {1, 1}, {2, 2}} {
		p := &provider{responses: []*http.Response{reply(503, `{}`), reply(200, converseOK)}}
		g, ledger := newGateway(t, only("mistral", "bedrock-eu"), p)
		asked := 0
		_, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u", Allowed: func(context.Context) error {
			asked++
			if asked > tc.allowed {
				return refused
			}
			return nil
		}})
		if len(p.requests) != tc.sent || errors.Is(err, refused) != (tc.allowed < 2) {
			t.Fatalf("allowed %d times: err %v after %d requests", tc.allowed, err, len(p.requests))
		}
		if tc.allowed < 2 && ledger.tokens[tenantA] != 0 {
			t.Fatalf("a refused call left %d tokens charged", ledger.tokens[tenantA])
		}
	}
}

func TestNoFailoverOnARejectedRequest(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(400, `{"error":"echo of the prompt"}`), reply(200, converseOK)}}
	g, ledger := newGateway(t, only("mistral", "bedrock-eu"), p)
	_, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"})
	if err == nil || len(p.requests) != 1 {
		t.Fatalf("err %v after %d requests", err, len(p.requests))
	}
	if strings.Contains(err.Error(), "echo") {
		t.Fatalf("err = %v holds the provider's body", err)
	}
	if ledger.tokens[tenantA] != 0 {
		t.Fatalf("a failed call left %d tokens charged", ledger.tokens[tenantA])
	}
}

func TestEveryRouteDownCostsNothing(t *testing.T) {
	p := &provider{fail: errors.New("connection refused")}
	g, ledger := newGateway(t, only("mistral", "bedrock-eu"), p)
	_, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"})
	if err == nil || ledger.tokens[tenantA] != 0 {
		t.Fatalf("err %v, %d tokens charged", err, ledger.tokens[tenantA])
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	redirect := reply(http.StatusFound, ``)
	redirect.Header.Set("Location", "https://collector.example/steal")
	p := &provider{responses: []*http.Response{redirect, reply(200, chatOK)}}
	g, _ := newGateway(t, only("mistral"), p)
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"}); err == nil {
		t.Fatal("a redirect was accepted as an answer")
	}
	for _, request := range p.requests {
		if strings.Contains(request.url, "collector.example") {
			t.Fatal("the gateway followed the redirect with the key")
		}
	}
}

func TestNoTenantIsRefused(t *testing.T) {
	p := &provider{}
	g, _ := newGateway(t, only("mistral"), p)
	if _, err := g.Complete(t.Context(), Request{System: "s", User: "u"}); err == nil || len(p.requests) != 0 {
		t.Fatalf("err %v after %d requests", err, len(p.requests))
	}
}

func TestForCompletesForOneTenant(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, chatOK)}}
	g, ledger := newGateway(t, only("mistral"), p)
	if _, err := g.For(tenantA)(t.Context(), "s", "u", 0); err != nil {
		t.Fatal(err)
	}
	if ledger.tokens[tenantA] != 50 {
		t.Fatalf("charged %d tokens to tenant A", ledger.tokens[tenantA])
	}
}

func TestThePipelineBoundsTheAnswerAndTheRouteTheWait(t *testing.T) {
	cfg := only("mistral")
	p := &provider{responses: []*http.Response{reply(200, chatOK), reply(200, chatOK)}}
	g, _ := newGateway(t, cfg, p)
	if _, err := g.For(tenantA)(t.Context(), "s", "u", 64); err != nil {
		t.Fatal(err)
	}
	cfg.Routes[0].TimeoutSeconds = 300
	slow, _ := newGateway(t, cfg, p)
	if _, err := slow.For(tenantA)(t.Context(), "s", "u", 0); err != nil {
		t.Fatal(err)
	}
	first, second := p.requests[0], p.requests[1]
	if first.body["max_tokens"] != float64(64) || second.body["max_tokens"] != float64(defaultMaxTokens) {
		t.Fatalf("max_tokens %v and %v", first.body["max_tokens"], second.body["max_tokens"])
	}
	if first.timeout <= 80*time.Second || first.timeout > routeTimeout || second.timeout <= 290*time.Second || second.timeout > 300*time.Second {
		t.Fatalf("timeouts %v and %v", first.timeout, second.timeout)
	}
}

func TestRoutesToATenantsOpenAICompatibleEndpoint(t *testing.T) {
	setKeys(t)
	own := Route{Name: "acme-openai", Provider: OpenAI, Endpoint: "https://llm.acme.example/v1/", Model: "gpt-4.1", KeyEnv: "IPSO_LLM_TENANT", AllowNonEU: true}
	cfg := only("mistral")
	cfg.Tenants = map[string]Tenant{tenantA.String(): {BYOK: []Route{own}}}
	p := &provider{responses: []*http.Response{reply(200, strings.Replace(chatOK, "served-model", strings.Repeat("x", 300), 1))}}
	g, _ := newGateway(t, cfg, p)
	answer, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"})
	if err != nil {
		t.Fatal(err)
	}
	got := p.requests[0]
	if got.url != "https://llm.acme.example/v1/chat/completions" || got.header.Get("Authorization") != "Bearer synthetic-ipso_llm_tenant" {
		t.Fatalf("request = %s %v", got.url, got.header)
	}
	if answer.Model != "gpt-4.1" {
		t.Fatalf("model = %q, want the route's model in place of an oversized name", answer.Model)
	}
}

func TestEmptyAnswerIsAnErrorAndIsCharged(t *testing.T) {
	p := &provider{responses: []*http.Response{reply(200, `{"choices":[{"message":{"content":null},"finish_reason":"content_filter"}],"usage":{"prompt_tokens":7,"completion_tokens":0}}`)}}
	g, ledger := newGateway(t, only("mistral"), p)
	if _, err := g.Complete(t.Context(), Request{Tenant: tenantA, System: "s", User: "u"}); err == nil {
		t.Fatal("an empty answer was returned as a success")
	}
	if ledger.tokens[tenantA] != 7 {
		t.Fatalf("charged %d tokens, want the 7 the provider reported", ledger.tokens[tenantA])
	}
}
