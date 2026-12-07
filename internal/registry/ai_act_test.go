package registry

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestAIActGuardrails is the code rule of ADR-0152. Application code does not import a product
// analytics client, a verdict or proposal read does not group or order by a person, and the two
// inbox surfaces that show a model id also show the AI-generated label.
func TestAIActGuardrails(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	var analytics []string
	var keyed []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipAIActDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if aiActAnalyticsFile(rel) && analyticsClient.Match(data) {
			analytics = append(analytics, rel)
		}
		if aiActSQLFile(rel) {
			for _, clause := range orderClauses(data) {
				if personKey.Match(clause) {
					keyed = append(keyed, rel)
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(analytics) != 0 {
		t.Errorf("product analytics client in %v", analytics)
	}
	if len(keyed) != 0 {
		t.Errorf("verdict or proposal read grouped or ordered by a person in %v", keyed)
	}
	checkInboxLabel(t, filepath.Join(root, "web", "src", "views", "Inbox.tsx"))
	checkModelLabelComponent(t, filepath.Join(root, "web", "src", "components", "ModelLabel.tsx"))
	checkViewUsesModelLabel(t, filepath.Join(root, "web", "src", "views", "DecisionDetail.tsx"), "model_id")
	checkViewUsesModelLabel(t, filepath.Join(root, "web", "src", "views", "NewDecision.tsx"), "ai_generated")
	checkPromptPremiseReason(t, filepath.Join(root, "web", "src", "views", "Premises.tsx"))
	checkAdvisoryVerdictSurfaces(t, root)
	checkSupersessionOffer(t, root)
}

func skipAIActDir(name string) bool {
	switch name {
	case ".git", "node_modules", "dist", "testdata", "pgtest", "migrations", "vendor":
		return true
	default:
		return false
	}
}

func aiActAnalyticsFile(rel string) bool {
	switch {
	case strings.HasSuffix(rel, ".go"), rel == "go.mod", rel == "web/package.json":
		return true
	case strings.HasPrefix(rel, "web/") && !strings.Contains(rel, "package-lock") && webAnalyticsExt(rel):
		return true
	case strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml")):
		return true
	default:
		return false
	}
}

func webAnalyticsExt(rel string) bool {
	for _, ext := range []string{".html", ".ts", ".tsx", ".js", ".mjs"} {
		if strings.HasSuffix(rel, ext) {
			return true
		}
	}
	return false
}

// aiActSQLFile is a verdict or proposal read. Identity, role bindings, and SCIM stay out: the
// audit log of person writes is a security record, not a product metric (ADR-0152).
func aiActSQLFile(rel string) bool {
	if !strings.HasSuffix(rel, ".go") || strings.Contains(rel, "/identity/") {
		return false
	}
	return strings.HasPrefix(rel, "internal/") || strings.HasPrefix(rel, "trackers/") || strings.HasPrefix(rel, "chat/")
}

var (
	analyticsClient = regexp.MustCompile(`(?i)(\bposthog\b|\bplausible\b|\bmixpanel\b|\bamplitude\b|segmentio/analytics|@segment/|\bumami\b)`)
	orderBy         = regexp.MustCompile("(?is)\\b(?:group|order)\\s+by\\s+([^;`]{0,300})")
	personKey       = regexp.MustCompile(`(?i)\b(?:principal(?:_id)?|approver(?:_id)?|author(?:_[a-z]+)?|person(?:_[a-z]+)?)\b`)
)

func orderClauses(src []byte) [][]byte {
	found := orderBy.FindAllSubmatch(src, -1)
	out := make([][]byte, 0, len(found))
	for _, match := range found {
		if len(match) > 1 {
			out = append(out, match[1])
		}
	}
	return out
}

func checkInboxLabel(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	label := functionSource(t, src, "ModelLabel")
	if !strings.Contains(label, "AI-generated") || !strings.Contains(label, "modelID") || !strings.Contains(label, "promptVersion") {
		t.Errorf("ModelLabel must show AI-generated with the model id and the prompt version")
	}
	note := functionSource(t, src, "Advisory")
	const sentence = "A person approves it, and it does not block a merge."
	if !strings.Contains(note, sentence) && !strings.Contains(src, "const advisory = '"+sentence+"'") {
		t.Errorf("the advisory sentence is missing")
	}
	for _, name := range []string{"PullRequest", "DraftedCheck"} {
		body := functionSource(t, src, name)
		if !strings.Contains(body, "<ModelLabel") || !strings.Contains(body, "model_id") || !strings.Contains(body, "prompt_version") || !strings.Contains(body, "<Advisory") {
			t.Errorf("%s must label the model draft and say it does not block", name)
		}
	}
	agent := functionSource(t, src, "FromAgent")
	if strings.Contains(agent, "ModelLabel") || strings.Contains(agent, "model_id") || strings.Contains(agent, "AI-generated") {
		t.Errorf("a coding-agent proposal has no model id and must not carry the model label")
	}
	// A relation hint is model output about any proposal, an agent's included, so it carries its own label and says it
	// changes nothing, and its link names the decision by the id the server stored (ADR-0152 decision 5, ADR-0172).
	relations := functionSource(t, src, "Relations")
	const hint = "A model compared this proposal with the decisions in force. The hint changes nothing: a person decides."
	if !strings.Contains(relations, "<ModelLabel") || !strings.Contains(relations, "model_id") || !strings.Contains(relations, "prompt_version") ||
		(!strings.Contains(relations, hint) && !strings.Contains(src, "const relationAdvisory = '"+hint+"'")) {
		t.Errorf("Relations must label the hint with the model id and the prompt version and say it changes nothing")
	}
	if !strings.Contains(relations, "decisionPath(hint.decision_id)") {
		t.Errorf("Relations must link a decision by its id")
	}
	for _, name := range []string{"PullRequest", "FromAgent"} {
		if !strings.Contains(functionSource(t, src, name), "<Relations") {
			t.Errorf("%s must show the relation hints", name)
		}
	}
}

// checkPromptPremiseReason keeps a reason of a prompt probe labelled as AI-generated, with the model and the prompt,
// and its quote, which is text of a public page, never rendered as markup (ADR-0179).
func checkPromptPremiseReason(t *testing.T, path string) {
	t.Helper()
	checkViewUsesModelLabel(t, path, "model_id")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	if !strings.Contains(src, "prompt_version") || !strings.Contains(src, "reason.quote") || strings.Contains(src, "dangerouslySetInnerHTML") {
		t.Errorf("%s must show the quote as text with its model and prompt version", path)
	}
}

func checkModelLabelComponent(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if !strings.Contains(src, "AI-generated") || !strings.Contains(src, "modelID") || !strings.Contains(src, "promptVersion") {
		t.Errorf("%s must render AI-generated with modelID and promptVersion", path)
	}
}

func checkViewUsesModelLabel(t *testing.T, path, requiredToken string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	if !strings.Contains(src, "<ModelLabel") || !strings.Contains(src, requiredToken) {
		t.Errorf("%s must pair %s with <ModelLabel", path, requiredToken)
	}
}

// checkAdvisoryVerdictSurfaces enforces ADR-0152 decision 5 and IPSO-162 on both the web app
// advisory verdict surfaces and the GitHub advisory check run publisher.
func checkAdvisoryVerdictSurfaces(t *testing.T, root string) {
	t.Helper()
	listPath := filepath.Join(root, "web", "src", "components", "AdvisoryVerdictsList.tsx")
	listData, err := os.ReadFile(listPath)
	if err != nil {
		t.Fatal(err)
	}
	listSrc := string(listData)
	for _, want := range []string{
		"<ModelLabel",
		"model_id",
		"prompt_version",
		"Does not block a merge",
		"decisionPath(verdict.decision_id)",
	} {
		if !strings.Contains(listSrc, want) {
			t.Errorf("%s missing required AI Act guardrail %q", listPath, want)
		}
	}
	if strings.Contains(listSrc, "dangerouslySetInnerHTML") {
		t.Errorf("%s must render model reasons strictly as plain text", listPath)
	}
	for _, view := range []string{
		filepath.Join(root, "web", "src", "views", "Advisory.tsx"),
		filepath.Join(root, "web", "src", "views", "DecisionDetail.tsx"),
	} {
		data, err := os.ReadFile(view)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "<AdvisoryVerdictsList") {
			t.Errorf("%s must render <AdvisoryVerdictsList", view)
		}
	}
	checkPath := filepath.Join(root, "internal", "integrations", "advisory_check.go")
	checkData, err := os.ReadFile(checkPath)
	if err != nil {
		t.Fatal(err)
	}
	checkSrc := string(checkData)
	if !strings.Contains(checkSrc, `advisoryConclusion = "neutral"`) {
		t.Errorf("%s must fix advisory check run conclusion to neutral", checkPath)
	}
	for _, forbidden := range []string{`"action_required"`, `conclusion: "failure"`, `"conclusion": "failure"`} {
		if strings.Contains(checkSrc, forbidden) {
			t.Errorf("%s must never conclude %s", checkPath, forbidden)
		}
	}
}

// checkSupersessionOffer holds ADR-0152 decision 5 on the offer made after an approval (ADR-0177). It
// shows model output again, so it carries the label, says that it records nothing, names the old decision
// by the id the server stored, and is made for a supersedes hint only.
func checkSupersessionOffer(t *testing.T, root string) {
	t.Helper()
	offerPath := filepath.Join(root, "web", "src", "components", "SupersessionOffer.tsx")
	data, err := os.ReadFile(offerPath)
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"<ModelLabel",
		"model_id",
		"prompt_version",
		"A model said the new decision replaces this one. Nothing is recorded until you send the supersession form.",
		"supersessionOfferPath(hint.decision_id, decisionId,",
		"hint.relation === 'supersedes'",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("%s missing required AI Act guardrail %q", offerPath, want)
		}
	}
	if strings.Contains(src, "dangerouslySetInnerHTML") {
		t.Errorf("%s must render a hint title strictly as plain text", offerPath)
	}
	actionsPath := filepath.Join(root, "web", "src", "views", "ReviewActions.tsx")
	actions, err := os.ReadFile(actionsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actions), "<SupersessionOffer") {
		t.Errorf("%s must render <SupersessionOffer", actionsPath)
	}
}

func functionSource(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "function "+name+"(")
	if start < 0 {
		t.Fatalf("function %s is missing", name)
	}
	rest := src[start+1:]
	next := strings.Index(rest, "\nfunction ")
	if next < 0 {
		return src[start:]
	}
	return src[start : start+1+next]
}

// A read of proposals may group by kind, prompt version and model, and never by who answered (ADR-0012,
// ADR-0166): the guard names the approver beside the principal and the author.
func TestGuardrailNamesWhoAnswered(t *testing.T) {
	for query, want := range map[string]bool{
		"SELECT count(*) FROM proposals.approval GROUP BY approver_id":                   true,
		"SELECT count(*) FROM proposals.approval a GROUP BY a.outcome, approver":         true,
		"SELECT * FROM proposals.approval ORDER BY approver_id DESC":                     true,
		"SELECT count(*) FROM answered GROUP BY kind, prompt_version, model_id":          false,
		"SELECT count(*) FROM answered GROUP BY kind ORDER BY kind, prompt_version":      false,
		"SELECT count(*) FILTER (WHERE outcome = 'approved') FROM proposals.approval a":  false,
		"SELECT * FROM proposals.approval GROUP BY outcome, approver_id, prompt_version": true,
	} {
		caught := false
		for _, clause := range orderClauses([]byte(query)) {
			caught = caught || personKey.Match(clause)
		}
		if caught != want {
			t.Errorf("%q: caught = %v, want %v", query, caught, want)
		}
	}
}
