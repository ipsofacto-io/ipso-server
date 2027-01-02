package telemetrystack

import (
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const rulesFile = "rules/ipso-slo.yaml"

// objectives are the targets of the service level objectives that the metrics can measure: the share of events that
// has to be good, and the bound in seconds of the ones that have a time to keep. A change here is a change of a
// promise.
var objectives = map[string]struct {
	target float64
	within string
}{
	"api-availability":      {0.995, ""},
	"check-completion":      {0.99, "60"},
	"mcp-latency":           {0.95, "0.4"},
	"notification-delivery": {0.99, "300"},
}

// rule is one rule of the file, with the fields a recording rule or an alert has.
type rule struct {
	Record      string            `yaml:"record"`
	Alert       string            `yaml:"alert"`
	Expr        string            `yaml:"expr"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

func (r rule) name() string { return r.Record + r.Alert }

func readRules(t *testing.T) []rule {
	t.Helper()
	raw, err := os.ReadFile(rulesFile)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Interval string `yaml:"interval"`
			Rules    []rule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	// The alerts count bad events as 60 times a sum of per-second rates, which holds for one evaluation a minute.
	if len(file.Groups) != 1 || file.Groups[0].Interval != "1m" {
		t.Fatalf("%s needs one group with an interval of 1m", rulesFile)
	}
	return file.Groups[0].Rules
}

var (
	recordedPattern = regexp.MustCompile(`\bipso_slo:[a-z0-9_:]+`)
	boundPattern    = regexp.MustCompile(`([a-z_]+_bucket)\{[^}]*\ble="([^"]*)"`)
	sloPattern      = regexp.MustCompile(`slo=~?"([^"]*)"`)
)

func TestRulesUseOnlyWhatTheCodeSends(t *testing.T) {
	allowed := sentLabels()
	allowed["slo"] = true
	recorded := map[string]bool{}
	for _, r := range readRules(t) {
		for _, name := range namePattern.FindAllString(r.Expr, -1) {
			if !emitted[name] {
				t.Errorf("%s: %q is not a metric the code sends", r.name(), name)
			}
		}
		for _, label := range labelsOf(r.Expr, "") {
			if !allowed[label] || personal.MatchString(label) {
				t.Errorf("%s: the label %q is not one the code sends, or could name a person", r.name(), label)
			}
		}
		// A recorded series is used after it is recorded, so an evaluation reads the value of the same minute.
		for _, name := range recordedPattern.FindAllString(r.Expr, -1) {
			if !recorded[name] {
				t.Errorf("%s reads %s before it is recorded", r.name(), name)
			}
		}
		if r.Record != "" {
			recorded[r.Record] = true
		}
	}
}

func TestRulesHoldTheObjectives(t *testing.T) {
	series := map[string]map[string]rule{}
	for _, r := range readRules(t) {
		if r.Record == "" {
			for _, m := range sloPattern.FindAllStringSubmatch(r.Expr, -1) {
				for _, slo := range strings.Split(m[1], "|") {
					if _, ok := objectives[slo]; !ok {
						t.Errorf("%s selects the objective %q, which does not exist", r.Alert, slo)
					}
				}
			}
			continue
		}
		slo := r.Labels["slo"]
		if len(r.Labels) != 1 || slo == "" {
			t.Errorf("%s has the labels %v, want slo only", r.Record, r.Labels)
		}
		if series[slo] == nil {
			series[slo] = map[string]rule{}
		}
		if _, twice := series[slo][r.Record]; twice {
			t.Errorf("%s of %s is recorded twice", r.Record, slo)
		}
		series[slo][r.Record] = r
	}
	if len(series) != len(objectives) {
		t.Errorf("the rules have %d objectives, want %d", len(series), len(objectives))
	}
	for slo, want := range objectives {
		budget, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(series[slo]["ipso_slo:budget:ratio"].Expr, "vector("), ")"), 64)
		if err != nil || math.Abs(1-budget-want.target) > 1e-9 {
			t.Errorf("%s: the budget is %v (%v), want what a target of %v leaves", slo, budget, err, want.target)
		}
		if series[slo]["ipso_slo:total:rate5m"].Expr == "" {
			t.Errorf("%s has no total", slo)
		}
		bad := series[slo]["ipso_slo:bad:rate5m"].Expr
		if bad == "" {
			t.Errorf("%s has no bad events", slo)
		}
		within := ""
		if m := boundPattern.FindStringSubmatch(bad); m != nil {
			within = m[2]
		}
		if within != want.within {
			t.Errorf("%s: a good event ends within %q seconds, want %q", slo, within, want.within)
		}
	}
}

func TestEveryAlertSaysWhatToDo(t *testing.T) {
	guide, err := os.ReadFile("../../docs/telemetry.md")
	if err != nil {
		t.Fatal(err)
	}
	var alerts int
	for _, r := range readRules(t) {
		if r.Alert == "" {
			continue
		}
		alerts++
		if severity := r.Labels["severity"]; severity != "page" && severity != "ticket" {
			t.Errorf("%s has the severity %q, want page or ticket", r.Alert, severity)
		}
		if r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
			t.Errorf("%s has no summary or no description", r.Alert)
		}
		if want := "https://docs.ipsoplatform.io/reference/server/telemetry#when-an-alert-fires"; r.Annotations["runbook_url"] != want {
			t.Errorf("%s links to %q, want %q", r.Alert, r.Annotations["runbook_url"], want)
		}
		if !strings.Contains(string(guide), "`"+r.Alert+"`") {
			t.Errorf("docs/telemetry.md does not name %s", r.Alert)
		}
	}
	if alerts != 5 {
		t.Errorf("%d alerts, want 5", alerts)
	}
	if !strings.Contains(string(guide), "\n### When an alert fires\n") {
		t.Error("docs/telemetry.md has no section for the link of the alerts")
	}
}

func TestTheObjectivesDashboardReadsTheRules(t *testing.T) {
	recorded := map[string]bool{}
	for _, r := range readRules(t) {
		if r.Record != "" {
			recorded[r.Record] = true
		}
	}
	d, ok := readDashboards(t)[sloDashboard]
	if !ok {
		t.Fatal("there is no dashboard for the objectives")
	}
	if len(d.Templating.List) != 1 || d.Templating.List[0].Name != "datasource" {
		t.Errorf("the variables are %v, want the data source only", d.Templating.List)
	}
	ids := map[int]bool{}
	for _, p := range d.Panels {
		if ids[p.ID] {
			t.Errorf("panel id %d is used twice", p.ID)
		}
		ids[p.ID] = true
		if p.Type == "row" {
			continue
		}
		if p.Datasource == nil || p.Datasource.UID != "${datasource}" || len(p.Targets) == 0 {
			t.Errorf("panel %q has no query on the datasource variable", p.Title)
		}
		for _, target := range p.Targets {
			names := recordedPattern.FindAllString(target.Expr, -1)
			if len(names) == 0 {
				t.Errorf("panel %q reads no recorded series", p.Title)
			}
			for _, name := range names {
				if !recorded[name] {
					t.Errorf("panel %q reads %s, which no rule records", p.Title, name)
				}
			}
			for _, label := range labelsOf(target.Expr, target.LegendFormat) {
				if label != "slo" {
					t.Errorf("panel %q uses the label %s, and a recorded series has only slo", p.Title, label)
				}
			}
			if target.LegendFormat != "{{slo}}" {
				t.Errorf("panel %q has the legend %q, want the objective", p.Title, target.LegendFormat)
			}
		}
	}
}
