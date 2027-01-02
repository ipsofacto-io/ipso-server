//go:build integration

package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso-server/internal/integrations"
	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/migrate"
	"github.com/ipsofacto-io/ipso-server/internal/pgtest"
)

// The model call the tracker webhook gets carries the opt-in of the tenant (ADR-0222): nothing is sent with
// extraction off, and the fallback route gets nothing when it goes off while the first route is failing.
func TestTheTicketModelCallNeedsTheOptInBeforeEveryRoute(t *testing.T) {
	pg := server.NewDatabase(t)
	if _, err := migrate.Run(t.Context(), pg.DSN(pgtest.Migrate)); err != nil {
		t.Fatal(err)
	}
	db := pg.Open(t, pgtest.App)
	tenant := uuid.MustParse("00000000-0000-4000-8000-0000000000aa")
	pgtest.SeedEveryTable(t, db, tenant.String())
	set := func(on bool) {
		if err := pgtest.WithTenant(context.Background(), db, tenant.String(), func(tx *sql.Tx) error {
			_, err := llmgw.SetTenantPolicy(context.Background(), tx, tenant, llmgw.TenantPolicy{AllowDecisionExtraction: on})
			return err
		}); err != nil {
			t.Error(err)
		}
	}
	var calls atomic.Int64
	var turnOff atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if turnOff.Load() {
			set(false)
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"served-model","choices":[{"message":{"role":"assistant","content":"{}"}}],"usage":{"prompt_tokens":4,"completion_tokens":1}}`)
	}))
	t.Cleanup(provider.Close)
	t.Setenv("IPSO_LLM_LOCAL", "test-key")
	t.Setenv("IPSO_LLM_MISTRAL", "not-used-by-this-test")
	route := func(name string) string {
		return fmt.Sprintf(`{"name":%q,"provider":"openai","model":"served-model","endpoint":%q,"key_env":"IPSO_LLM_LOCAL","allow_non_eu":true}`, name, provider.URL)
	}
	path := filepath.Join(t.TempDir(), "gateway.json")
	config := fmt.Sprintf(`{"routes":[{"name":"mistral","provider":"mistral","model":"mistral-medium-latest","key_env":"IPSO_LLM_MISTRAL"}],"default":["mistral"],"monthly_tokens":100000,"tenants":{%q:{"byok":[%s,%s]}}}`, tenant, route("first"), route("fallback"))
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	_, complete, err := buildAPIGateway(db, path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		on, turnOff bool
		calls       int64
		err         error
	}{
		{"off", false, false, 0, integrations.ErrNotOptedIn},
		{"off while the first route fails", true, true, 1, integrations.ErrNotOptedIn},
		{"on", true, false, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set(tc.on)
			turnOff.Store(tc.turnOff)
			calls.Store(0)
			if _, _, err := complete(t.Context(), tenant, "s", "u", 10); !errors.Is(err, tc.err) || calls.Load() != tc.calls {
				t.Fatalf("err %v after %d requests, want %v after %d", err, calls.Load(), tc.err, tc.calls)
			}
		})
	}
}
