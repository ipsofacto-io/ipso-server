//go:build sandbox

// Package sandbox holds the smoke test of the control-plane sandbox overlay.
package sandbox

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	defaultAPI  = "http://127.0.0.1:8080"
	defaultDex  = "https://localhost:5556"
	password    = "sandbox-dev-only"
	startupTime = 3 * time.Minute
)

var apiClient = &http.Client{Timeout: 15 * time.Second}

func setting(t *testing.T, name, fallback string) string {
	t.Helper()
	if value := os.Getenv(name); value != "" {
		return value
	}
	if fallback == "" {
		t.Fatalf("%s is not set", name)
	}
	return fallback
}

func dexClient(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(setting(t, "IPSO_SMOKE_CA", ""))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("IPSO_SMOKE_CA holds no certificate")
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
}

func token(t *testing.T, username string) string {
	t.Helper()
	form := url.Values{
		"grant_type":    {"password"},
		"scope":         {"openid"},
		"username":      {username},
		"password":      {password},
		"client_id":     {"ipso-api"},
		"client_secret": {setting(t, "IPSO_API_CLIENT_SECRET", "")},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, setting(t, "IPSO_SMOKE_DEX", defaultDex)+"/dex/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := dexClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &answer) != nil || answer.AccessToken == "" {
		t.Fatalf("token for %s: status %d: %s", username, resp.StatusCode, body)
	}
	return answer.AccessToken
}

func call(t *testing.T, method, path, bearer, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, setting(t, "IPSO_SMOKE_API", defaultAPI)+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for attempt := 0; attempt < 8; attempt++ {
		if attempt > 0 {
			var retryBody io.Reader
			if body != "" {
				retryBody = strings.NewReader(body)
			}
			req, err = http.NewRequestWithContext(t.Context(), method, setting(t, "IPSO_SMOKE_API", defaultAPI)+path, retryBody)
			if err != nil {
				t.Fatal(err)
			}
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
		}
		resp, err := apiClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			return resp.StatusCode, raw
		}
		wait := time.Second
		if header := resp.Header.Get("Retry-After"); header != "" {
			if seconds, err := time.ParseDuration(header + "s"); err == nil && seconds > 0 {
				wait = seconds
			}
		}
		time.Sleep(wait)
	}
	t.Fatal("the API stayed rate limited")
	return 0, nil
}

func waitForHealth(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(startupTime)
	url := setting(t, "IPSO_SMOKE_API", defaultAPI) + "/healthz"
	for time.Now().Before(deadline) {
		resp, err := apiClient.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatal("the API did not become healthy")
}

func TestSandboxRolesAndSeed(t *testing.T) {
	waitForHealth(t)
	admin := token(t, "admin@sandbox.local")
	owner := token(t, "owner@sandbox.local")
	auditor := token(t, "auditor@sandbox.local")

	for _, bearer := range []string{admin, owner, auditor} {
		status, body := call(t, http.MethodGet, "/v1/scopes", bearer, "")
		if status != http.StatusOK || !bytes.Contains(body, []byte(`"selector":"sandbox"`)) {
			t.Fatalf("scopes: status %d: %s", status, body)
		}
	}

	status, body := call(t, http.MethodGet, "/v1/decisions/keep-sandbox-buckets-private", admin, "")
	if status != http.StatusOK || !bytes.Contains(body, []byte("keep-sandbox-buckets-private")) {
		t.Fatalf("decision: status %d: %s", status, body)
	}
	status, body = call(t, http.MethodGet, "/v1/human-proposals", admin, "")
	if status != http.StatusOK || !bytes.Contains(body, []byte("Require TLS on sandbox ingress")) {
		t.Fatalf("pending proposal: status %d: %s", status, body)
	}
	status, body = call(t, http.MethodGet, "/v1/waivers?valid="+url.QueryEscape(time.Now().UTC().Add(2*time.Second).Format(time.RFC3339)), admin, "")
	if status != http.StatusOK || !bytes.Contains(body, []byte("SANDBOX-1")) {
		t.Fatalf("waiver: status %d: %s", status, body)
	}
	status, body = call(t, http.MethodGet, "/v1/verdicts?repo=sandbox/control-plane", admin, "")
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"verdicts":[{`)) {
		t.Fatalf("verdicts: status %d: %s", status, body)
	}

	status, body = call(t, http.MethodGet, "/v1/audit-log", auditor, "")
	if status != http.StatusOK {
		t.Fatalf("auditor audit log: status %d: %s", status, body)
	}
	status, body = call(t, http.MethodPost, "/v1/human-proposals", auditor, `{"title":"Denied","statement":"Denied","scope_refs":["sandbox"]}`)
	if status != http.StatusForbidden {
		t.Fatalf("auditor proposal: status %d: %s", status, body)
	}

	status, body = call(t, http.MethodPost, "/v1/human-proposals", owner, `{"title":"Smoke pending approval","statement":"A throwaway proposal for the role split.","scope_refs":["sandbox"]}`)
	if status != http.StatusCreated {
		t.Fatalf("owner proposal: status %d: %s", status, body)
	}
	var created struct {
		ProposalID string `json:"proposal_id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ProposalID == "" {
		t.Fatalf("proposal answer: %s", body)
	}
	approval := `{"outcome":"approved","decision":{"body":{"slug":"smoke-pending-approval","title":"Smoke pending approval"},"scope_refs":["` + scopeID(t, admin) + `"],"valid_from":"2026-12-21T00:00:00Z"}}`
	status, body = call(t, http.MethodPost, "/v1/human-proposals/"+created.ProposalID+"/approval", admin, approval)
	if status != http.StatusForbidden {
		t.Fatalf("admin approval: status %d: %s", status, body)
	}
	status, body = call(t, http.MethodPost, "/v1/human-proposals/"+created.ProposalID+"/approval", owner, approval)
	if status != http.StatusCreated {
		t.Fatalf("owner approval: status %d: %s", status, body)
	}
}

func scopeID(t *testing.T, bearer string) string {
	t.Helper()
	status, body := call(t, http.MethodGet, "/v1/scopes", bearer, "")
	if status != http.StatusOK {
		t.Fatalf("scopes: status %d: %s", status, body)
	}
	var page struct {
		Scopes []struct {
			ID       string `json:"id"`
			Selector string `json:"selector"`
		} `json:"scopes"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	for _, scope := range page.Scopes {
		if scope.Selector == "sandbox" {
			return scope.ID
		}
	}
	t.Fatal("sandbox scope is missing")
	return ""
}
