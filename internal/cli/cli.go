// Package cli dispatches the ipso-server subcommands.
package cli

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver and wraps pgxpool for database/sql

	"github.com/ipsofacto-io/ipso/pkg/plancheck"

	"github.com/ipsofacto-io/ipso-server/eehooks"
	"github.com/ipsofacto-io/ipso-server/internal/controlplane"
	"github.com/ipsofacto-io/ipso-server/internal/identity"
	"github.com/ipsofacto-io/ipso-server/internal/integrations"
	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/login"
	"github.com/ipsofacto-io/ipso-server/internal/migrate"
	"github.com/ipsofacto-io/ipso-server/internal/proposals"
	"github.com/ipsofacto-io/ipso-server/internal/rls"
	"github.com/ipsofacto-io/ipso-server/internal/telemetry"
	"github.com/ipsofacto-io/ipso-server/internal/tenancy"
	"github.com/ipsofacto-io/ipso-server/internal/webapp"
	"github.com/ipsofacto-io/ipso-server/internal/worker"
	"github.com/ipsofacto-io/ipso-server/runtask"
	"github.com/ipsofacto-io/ipso-server/trackers"
)

// migrateDatabaseEnv names the only place the migration credential is read from.
// A flag would show the credential in the process list.
const migrateDatabaseEnv = "IPSO_MIGRATE_DATABASE_URL"

// webhookDBConns bounds the connections of the webhooks process. Each delivery that starts work holds one
// for its tenant lookup, which is a short read, and a delivery that cannot get one within the lookup
// timeout is answered 503 for GitHub to redeliver. A merged pull request job holds one at a time for a short
// read or write and none while it waits for a model. The database is shared with the api and the worker, so
// a burst of deliveries must not take every connection.
const webhookDBConns = 8

// The webhook service reads its secrets from the environment for the same reason.
const (
	appIDEnv         = "IPSO_GITHUB_APP_ID"
	appPrivateKeyEnv = "IPSO_GITHUB_APP_PRIVATE_KEY"
	webhookSecretEnv = "IPSO_GITHUB_WEBHOOK_SECRET"
	listenAddrEnv    = "IPSO_LISTEN_ADDR"
	defaultListen    = ":8080"
	// gatewayConfigEnv names the file that holds the configuration of the LLM gateway (ADR-0103). Without it
	// the webhooks service reads no discussion and calls no model. It holds route names and key variable
	// names, never a key, and it is not an IPSO_LLM_ variable, so no route can name it as its key.
	gatewayConfigEnv = "IPSO_GATEWAY_CONFIG"
	// connectorKeyEnv is the base64 of 32 bytes that seals tracker tokens (ADR-0133). Unset leaves the
	// tracker routes unmounted. It is not the tenant key.
	connectorKeyEnv = "IPSO_CONNECTOR_KEK"
)

// The run task service reads the same way. The bundle is verified at start and held in memory.
const (
	runTaskHMACEnv      = "IPSO_RUNTASK_HMAC_KEY"
	runTaskBundleEnv    = "IPSO_RUNTASK_BUNDLE"
	runTaskDigestEnv    = "IPSO_RUNTASK_BUNDLE_DIGEST"
	runTaskPublicKeyEnv = "IPSO_RUNTASK_BUNDLE_PUBLIC_KEY"
	runTaskPolicyEnv    = "IPSO_RUNTASK_ENV"
	runTaskHostEnv      = "IPSO_RUNTASK_HOST"
	runTaskPlanHostsEnv = "IPSO_RUNTASK_PLAN_HOSTS"
)

// The api and worker roles read their settings from the environment, and the database URL is a
// credential. It is the application role's: the migration credential is never read here, and a role
// refuses to start when it finds it (ADR-0094, ADR-0097).
const (
	databaseEnv    = "IPSO_DATABASE_URL"
	tenantEnv      = "IPSO_TENANT_ID"
	multiTenantEnv = "IPSO_MULTI_TENANT"
	oidcIssuerEnv  = "IPSO_OIDC_ISSUER"
	apiAudienceEnv = "IPSO_API_AUDIENCE"
	mcpIssuerEnv   = "IPSO_MCP_ISSUER"
	mcpResourceEnv = "IPSO_MCP_RESOURCE_URL"
	// ciAudienceEnv turns on verdict uploads (ADR-0102) together with the GitHub App settings.
	ciAudienceEnv = "IPSO_CI_AUDIENCE"
	// probeFileEnv names the worker heartbeat file. Empty uses the chart's default path (ADR-0140).
	probeFileEnv = "IPSO_PROBE_FILE"
)

// Version, Commit, and Date are set with -X at release time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// deps is the environment and the migration runner for one invocation.
// Tests inject both. The binary uses the process environment and the embedded migrations.
type deps struct {
	getenv  func(string) string
	migrate func(ctx context.Context, databaseURL string) ([]string, error)
	serve   func(ctx context.Context, listener net.Listener, cfg integrations.Config) error
	// runTasks and loadBundle serve the run task command. Tests inject both.
	runTasks   func(ctx context.Context, listener net.Listener, cfg integrations.RunTaskConfig) error
	loadBundle func(layout, digest, publicKey string) (runtask.PlanEvaluator, error)
	// openDB and controlPlane serve --role=api. Tests inject both.
	openDB       func(databaseURL string) (*sql.DB, error)
	controlPlane func(ctx context.Context, listener net.Listener, cfg controlplane.Config) error
	// openPool and runWorker serve --role=worker. Tests inject both.
	openPool  func(ctx context.Context, databaseURL string) (*pgxpool.Pool, error)
	runWorker func(ctx context.Context, cfg worker.Config) error
	// The tenant commands (ADR-0100). checkApplication is the start gate of the api role and checkMigration
	// refuses a superuser or BYPASSRLS role. Tests inject all of them.
	checkApplication func(ctx context.Context, db *sql.DB) error
	checkMigration   func(ctx context.Context, db *sql.DB) error
	provision        func(ctx context.Context, db *sql.DB, o tenancy.ProvisionOptions) (tenancy.ProvisionReport, error)
	exportTenant     func(ctx context.Context, db *sql.DB, o tenancy.ExportOptions) (tenancy.ExportReport, error)
	restoreTenant    func(ctx context.Context, db *sql.DB, o tenancy.RestoreOptions) (tenancy.RestoreReport, error)
	offboardTenant   func(ctx context.Context, db *sql.DB, o tenancy.OffboardOptions) (tenancy.OffboardReport, error)
	// The installation to tenant mapping (ADR-0101). installationAccount asks GitHub which account an
	// installation is on, bindInstallation writes the mapping, and installationTenant, unbindInstallation
	// (ADR-0125) and requireInstallations serve the webhooks command. Tests inject all of them.
	installationAccount  func(ctx context.Context, appID string, privateKey []byte, installation int64) (string, error)
	bindInstallation     func(ctx context.Context, db *sql.DB, o tenancy.BindOptions) (tenancy.BindReport, error)
	installationTenant   func(ctx context.Context, db *sql.DB, installation int64) (uuid.UUID, bool, error)
	unbindInstallation   func(ctx context.Context, db *sql.DB, installation int64) (uuid.UUID, bool, error)
	requireInstallations func(ctx context.Context, db *sql.DB) error
	// verifyLog serves audit-log verify (ADR-0126). Tests inject it.
	verifyLog func(ctx context.Context, db *sql.DB, tenant uuid.UUID) (identity.LogReport, error)
	// acceptance serves proposals acceptance (ADR-0166). Tests inject it.
	acceptance func(ctx context.Context, db *sql.DB, tenant uuid.UUID) (proposals.AcceptanceReport, error)
}

// Run executes one CLI invocation. args excludes the program name.
func Run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, stdout, stderr, deps{
		getenv:   os.Getenv,
		migrate:  migrate.Run,
		serve:    integrations.Serve,
		runTasks: integrations.ServeRunTasks,
		openDB: func(databaseURL string) (*sql.DB, error) {
			return sql.Open("pgx", databaseURL)
		},
		controlPlane: controlplane.Serve,
		openPool: func(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
			return pgxpool.New(ctx, databaseURL)
		},
		runWorker:        worker.Run,
		checkApplication: rls.Check,
		checkMigration:   migrate.RefusePrivilegedRole,
		provision:        tenancy.Provision,
		exportTenant:     tenancy.Export,
		restoreTenant:    tenancy.Restore,
		offboardTenant:   tenancy.Offboard,
		installationAccount: func(ctx context.Context, appID string, privateKey []byte, installation int64) (string, error) {
			app, err := integrations.NewApp(appID, privateKey)
			if err != nil {
				return "", err
			}
			return app.InstallationAccount(ctx, installation)
		},
		bindInstallation:     tenancy.BindInstallation,
		installationTenant:   tenancy.InstallationTenant,
		unbindInstallation:   tenancy.UnbindInstallation,
		requireInstallations: tenancy.RequireInstallationLookup,
		verifyLog:            identity.VerifyLog,
		acceptance:           proposals.Acceptance,
		loadBundle: func(layout, digest, publicKey string) (runtask.PlanEvaluator, error) {
			return plancheck.Load(layout, digest, publicKey)
		},
	})
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		fprintln(stderr, usage)
		return 2
	}
	if strings.HasPrefix(args[0], "--role") || strings.HasPrefix(args[0], "-role") {
		return roleCmd(ctx, args, stderr, d)
	}
	switch args[0] {
	case "migrate":
		if len(args) != 1 {
			fprintln(stderr, "usage: ipso-server migrate")
			return 2
		}
		return migrateCmd(ctx, stdout, stderr, d)
	case "tenant":
		return tenantCmd(ctx, args[1:], stdout, stderr, d)
	case "audit-log":
		return auditLogCmd(ctx, args[1:], stdout, stderr, d)
	case "proposals":
		return proposalsCmd(ctx, args[1:], stdout, stderr, d)
	case "webhooks":
		if len(args) != 1 {
			fprintln(stderr, "usage: ipso-server webhooks")
			return 2
		}
		return webhooksCmd(ctx, stderr, d)
	case "runtasks":
		if len(args) != 1 {
			fprintln(stderr, "usage: ipso-server runtasks")
			return 2
		}
		return runTasksCmd(ctx, stderr, d)
	case "probe":
		if len(args) != 1 {
			fprintln(stderr, "usage: ipso-server probe")
			return 2
		}
		return probeCmd(stderr, d)
	case "-h", "--help", "help", "version", "--version", "-v":
		fprintln(stdout, helpText())
		return 0
	default:
		// An enterprise binary adds commands. A name of this process is answered above, so a registered
		// command never replaces one.
		if command, ok := eehooks.Command(args[0]); ok {
			return command(ctx, args[1:], d.getenv, stderr)
		}
		fprintf(stderr, "unknown command %q\n%s\n", args[0], usage)
		return 2
	}
}

func helpText() string {
	return fmt.Sprintf("ipso-server %s (%s, %s)\n\n%s", Version, Commit, Date, usage)
}

const usage = `ipso-server is the ipso control plane.

usage:
  ipso-server --role=api
  ipso-server --role=worker
  ipso-server migrate
  ipso-server tenant create|export|restore|offboard|bind-installation
  ipso-server audit-log verify
  ipso-server proposals acceptance
  ipso-server webhooks
  ipso-server runtasks
  ipso-server probe

--role=api serves the control plane API on ` + listenAddrEnv + ` (default ` + defaultListen + `) as the application role. It
reads ` + databaseEnv + `, ` + tenantEnv + `, ` + oidcIssuerEnv + `, and ` + apiAudienceEnv + `, and optionally
the pair ` + mcpIssuerEnv + ` and ` + mcpResourceEnv + ` for the remote MCP handler, the pair
` + login.PublicURLEnv + ` and ` + login.ProvidersEnv + ` for browser sign-in, whose client secrets are the
variables the providers name, and ` + ciAudienceEnv + ` with ` + appIDEnv + ` and ` + appPrivateKeyEnv + ` for the
upload of verdicts by CI jobs, which it accepts with a GitHub Actions token only. It refuses to start as a role that can bypass row-level security, for a
tenant with no row, or when it holds the migration credential.

--role=worker works the jobs of the control plane on River, in the registry's PostgreSQL, as the
application role. It reads ` + databaseEnv + ` and ` + tenantEnv + `, serves no request, and runs the waiver notice
sweep and the premise sweep every hour. When ` + gatewayConfigEnv + ` names the configuration file of the LLM
gateway, it also sweeps decisions in force with no deterministic check every hour and drafts check proposals
through the gateway, and it probes the premises of kind prompt: each route reads its key from the IPSO_LLM_
variable it names, and the worker stops at start when the file or a key is wrong. Without it no check drafting
job or prompt probe runs and no model is called. It
refuses to start as a role that can bypass row-level security, for a tenant with no
row, before the schema is migrated, or when it holds the migration credential. After those gates it writes
a heartbeat file, ` + probeFileEnv + ` or the default path, for the chart's probe. The role all is not built
yet.

probe reads that heartbeat file and exits 0 when it is fresh. It opens no database and serves nothing. The
chart runs it in the worker container.

migrate applies the pending schema migrations and exits. It reads the
connection string from ` + migrateDatabaseEnv + ` and must run as the migration role.

tenant creates, exports, restores and offboards a tenant, and binds a GitHub App installation to it. Run
ipso-server tenant help for the commands, their flags and the credential each one uses.

audit-log verify checks the hash chain of the action log of a tenant and prints its head (ADR-0126). Run
ipso-server audit-log help for the flags.

proposals acceptance reads the share of the proposals of a tenant that reviewers approved, by prompt version and
model and never by person (ADR-0166). Run ipso-server proposals help for the flags.

webhooks serves the GitHub App webhook on ` + listenAddrEnv + ` (default ` + defaultListen + `). It reads
` + appIDEnv + `, ` + appPrivateKeyEnv + `, and ` + webhookSecretEnv + `, and opens ` + databaseEnv + `
as the application role to ask which tenant owns the installation of a delivery. A delivery from an
installation that no tenant owns starts nothing. Bind an installation first with
ipso-server tenant bind-installation. When an account uninstalls the App and GitHub confirms that the
installation is gone, the binding is removed. When ` + gatewayConfigEnv + ` names the configuration file of the LLM
gateway, a merged pull request also has its discussion read and turned into pending decision proposals for the
tenant of the installation, through the gateway, once an admin of that tenant turns decision extraction on. It
is off by default. Each route reads its key from the IPSO_LLM_ variable it
names, and the service stops at start when the file or a key is wrong. Without it no discussion is read and
no model is called.

runtasks serves the HCP Terraform run task on ` + listenAddrEnv + ` (default ` + defaultListen + `). It reads
` + runTaskHMACEnv + `, ` + runTaskBundleEnv + `, ` + runTaskDigestEnv + `,
and ` + runTaskPublicKeyEnv + `, and optionally ` + runTaskPolicyEnv + `, ` + runTaskHostEnv + `,
and ` + runTaskPlanHostsEnv + `. It holds no tenant data and opens no database connection.`

// roleCmd starts ipso-server by role, the form of ADR-0017. The roles api and worker are built, and all is
// not.
func roleCmd(ctx context.Context, args []string, stderr io.Writer, d deps) int {
	flags := flag.NewFlagSet("ipso-server", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	role := flags.String("role", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		fprintln(stderr, "usage: ipso-server --role=api|worker")
		return 2
	}
	switch *role {
	case "api":
		return apiCmd(ctx, stderr, d)
	case "worker":
		return workerCmd(ctx, stderr, d)
	case "all":
		fprintf(stderr, "role %q is not built yet\n", *role)
		return 2
	default:
		fprintf(stderr, "unknown role %q\nusage: ipso-server --role=api|worker\n", *role)
		return 2
	}
}

func apiCmd(ctx context.Context, stderr io.Writer, d deps) int {
	cfg, err := apiConfig(d.getenv)
	if err != nil {
		fprintf(stderr, "api: %v\n", err)
		return 1
	}
	address := d.getenv(listenAddrEnv)
	if address == "" {
		address = defaultListen
	}
	db, err := d.openDB(d.getenv(databaseEnv))
	if err != nil {
		fprintf(stderr, "api: open the database: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	cfg.DB = db
	cfg.Version = Version
	cfg.Web = webapp.Files()
	log, tel, stop, err := observe(ctx, stderr, d, "ipso-api")
	if err != nil {
		fprintf(stderr, "api: %v\n", err)
		return 1
	}
	defer stop()
	cfg.Log, cfg.Telemetry = log, tel
	if err := installConnectorKey(d.getenv); err != nil {
		fprintf(stderr, "api: %v\n", err)
		return 1
	}
	if path := d.getenv(gatewayConfigEnv); path != "" {
		gateway, complete, err := buildAPIGateway(db, path, cfg.Log)
		if err != nil {
			fprintf(stderr, "api: %v\n", err)
			return 1
		}
		cfg.Gateway = gateway
		eehooks.SetComplete(complete)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		fprintf(stderr, "api: %v\n", err)
		return 1
	}
	if err := d.controlPlane(ctx, listener, cfg); err != nil {
		fprintf(stderr, "api: %v\n", err)
		return 1
	}
	return 0
}

// parseMultiTenant reads IPSO_MULTI_TENANT strictly. Only "", "false", and "true" are accepted
// (ADR-0170).
func parseMultiTenant(getenv func(string) string) (bool, error) {
	switch getenv(multiTenantEnv) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true, false, or unset", multiTenantEnv)
	}
}

// tenantSettings reads what a role that serves one tenant needs before it connects: the database URL and
// the tenant, then the settings only that role has. It refuses the migration credential, so such a process
// cannot be started with the role that owns the tables.
func tenantSettings(getenv func(string) string, role string, own ...string) (uuid.UUID, error) {
	if getenv(migrateDatabaseEnv) != "" {
		return uuid.Nil, fmt.Errorf("%s is set: the %s role must not hold the migration credential", migrateDatabaseEnv, role)
	}
	for _, name := range append([]string{databaseEnv, tenantEnv}, own...) {
		if getenv(name) == "" {
			return uuid.Nil, fmt.Errorf("%s is not set", name)
		}
	}
	tenant, err := uuid.Parse(getenv(tenantEnv))
	if err != nil || tenant == uuid.Nil {
		return uuid.Nil, fmt.Errorf("%s is not a tenant id", tenantEnv)
	}
	return tenant, nil
}

// apiConfig reads the settings of the api role that need no connection.
func apiConfig(getenv func(string) string) (controlplane.Config, error) {
	if getenv(migrateDatabaseEnv) != "" {
		return controlplane.Config{}, fmt.Errorf("%s is set: the api role must not hold the migration credential", migrateDatabaseEnv)
	}
	multiTenant, err := parseMultiTenant(getenv)
	if err != nil {
		return controlplane.Config{}, err
	}
	var tenant uuid.UUID
	if multiTenant {
		if getenv(tenantEnv) != "" {
			return controlplane.Config{}, fmt.Errorf("%s and %s cannot both be set", multiTenantEnv, tenantEnv)
		}
		for _, name := range []string{databaseEnv, oidcIssuerEnv, apiAudienceEnv} {
			if getenv(name) == "" {
				return controlplane.Config{}, fmt.Errorf("%s is not set", name)
			}
		}
	} else {
		tenant, err = tenantSettings(getenv, "api", oidcIssuerEnv, apiAudienceEnv)
		if err != nil {
			return controlplane.Config{}, err
		}
	}
	if (getenv(mcpIssuerEnv) == "") != (getenv(mcpResourceEnv) == "") {
		return controlplane.Config{}, errors.New(mcpIssuerEnv + " and " + mcpResourceEnv + " are set together or not at all")
	}
	cfg := controlplane.Config{
		Tenant:         tenant,
		MultiTenant:    multiTenant,
		Issuer:         getenv(oidcIssuerEnv),
		Audience:       getenv(apiAudienceEnv),
		MCPIssuer:      getenv(mcpIssuerEnv),
		MCPResourceURL: getenv(mcpResourceEnv),
	}
	// Verdict uploads (ADR-0102): the audience of CI tokens turns them on, and then the GitHub App that maps a
	// repository to its installation is required. The App settings alone change nothing, because a deployment
	// may share them with the webhooks service.
	if ciAudience := getenv(ciAudienceEnv); ciAudience != "" {
		appID, appKey := getenv(appIDEnv), getenv(appPrivateKeyEnv)
		if appID == "" || appKey == "" {
			return controlplane.Config{}, errors.New(appIDEnv + " and " + appPrivateKeyEnv + " are required when " + ciAudienceEnv + " is set")
		}
		app, err := integrations.NewApp(appID, []byte(appKey))
		if err != nil {
			return controlplane.Config{}, err
		}
		cfg.CIAudience, cfg.Repositories = ciAudience, app
	}
	// Browser sign-in (ADR-0099): the public origin and the providers, together or not at all. A provider
	// names the variable that holds its client secret, so the JSON can be logged and committed.
	publicURL, providers := getenv(login.PublicURLEnv), getenv(login.ProvidersEnv)
	if (publicURL == "") != (providers == "") {
		return controlplane.Config{}, errors.New(login.PublicURLEnv + " and " + login.ProvidersEnv + " are set together or not at all")
	}
	if providers != "" {
		parsed, err := login.ParseProviders(strings.NewReader(providers))
		if err != nil {
			return controlplane.Config{}, err
		}
		cfg.PublicURL, cfg.Providers, cfg.Secrets = publicURL, parsed, getenv
	}
	return cfg, nil
}

// workerCmd works the jobs for the one tenant of IPSO_TENANT_ID until the process is told to stop. The
// start gates run in worker.Run, after the connection opens.
func workerCmd(ctx context.Context, stderr io.Writer, d deps) int {
	multiTenant, err := parseMultiTenant(d.getenv)
	if err != nil {
		fprintf(stderr, "worker: %v\n", err)
		return 1
	}
	if multiTenant {
		fprintf(stderr, "worker: %s is not supported for --role=worker\n", multiTenantEnv)
		return 1
	}
	tenant, err := tenantSettings(d.getenv, "worker")
	if err != nil {
		fprintf(stderr, "worker: %v\n", err)
		return 1
	}
	pool, err := d.openPool(ctx, d.getenv(databaseEnv))
	if err != nil {
		fprintf(stderr, "worker: open the database: %v\n", err)
		return 1
	}
	defer pool.Close()
	if err := installConnectorKey(d.getenv); err != nil {
		fprintf(stderr, "worker: %v\n", err)
		return 1
	}
	log, tel, stop, err := observe(ctx, stderr, d, "ipso-worker")
	if err != nil {
		fprintf(stderr, "worker: %v\n", err)
		return 1
	}
	defer stop()
	var gateway *llmgw.Gateway
	if path := d.getenv(gatewayConfigEnv); path != "" {
		// Share the one pgx pool with the budget ledger (ADR-0097). Closing ledgerDB does not close pool.
		ledgerDB := stdlib.OpenDBFromPool(pool)
		defer func() { _ = ledgerDB.Close() }()
		gateway, err = buildGateway(ledgerDB, path, log)
		if err != nil {
			fprintf(stderr, "worker: %v\n", err)
			return 1
		}
	}
	err = d.runWorker(ctx, worker.Config{
		Pool:          pool,
		Tenant:        tenant,
		Log:           log,
		Telemetry:     tel,
		HeartbeatPath: heartbeatPath(d.getenv),
		Gateway:       gateway,
	})
	if err != nil {
		fprintf(stderr, "worker: %v\n", err)
		return 1
	}
	return 0
}

// telemetryStopTimeout bounds the flush of telemetry when a role stops. A collector that is down must not
// hold the process past the grace period of its container.
const telemetryStopTimeout = 5 * time.Second

// observe builds the logger of a long-running role and starts its telemetry (ADR-0155). The logger adds the
// trace of the request or the job to a line that is written with its context. Telemetry is off, and the
// returned value nil, unless OTEL_EXPORTER_OTLP_ENDPOINT is set. stop flushes what is waiting to be sent.
func observe(ctx context.Context, stderr io.Writer, d deps, service string) (*slog.Logger, *telemetry.Telemetry, func(), error) {
	log := slog.New(telemetry.LogHandler(slog.NewJSONHandler(stderr, nil)))
	tel, shutdown, err := telemetry.Start(ctx, telemetry.Options{Service: service, Version: Version, Getenv: d.getenv, Logger: log})
	if err != nil {
		return nil, nil, nil, err
	}
	return log, tel, func() {
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemetryStopTimeout)
		defer cancel()
		_ = shutdown(flush)
	}, nil
}

// heartbeatPath is the file the worker writes. The probe reads the same variable.
func heartbeatPath(getenv func(string) string) string {
	if path := getenv(probeFileEnv); path != "" {
		return path
	}
	return worker.HeartbeatPath
}

// probeCmd is the chart's liveness check for a worker that opens no listener (ADR-0140).
func probeCmd(stderr io.Writer, d deps) int {
	if err := worker.Fresh(d.getenv(probeFileEnv), time.Now()); err != nil {
		fprintf(stderr, "probe: %v\n", err)
		return 1
	}
	return 0
}

func migrateCmd(ctx context.Context, stdout, stderr io.Writer, d deps) int {
	databaseURL := d.getenv(migrateDatabaseEnv)
	if databaseURL == "" {
		fprintf(stderr, "migrate: %s is not set\n", migrateDatabaseEnv)
		return 1
	}
	applied, err := d.migrate(ctx, databaseURL)
	if err != nil {
		fprintf(stderr, "migrate: %v\n", err)
		return 1
	}
	if len(applied) == 0 {
		fprintln(stdout, "no pending migrations")
		return 0
	}
	for _, name := range applied {
		fprintf(stdout, "applied %s\n", name)
	}
	return 0
}

func webhooksCmd(ctx context.Context, stderr io.Writer, d deps) int {
	for _, name := range []string{appIDEnv, appPrivateKeyEnv, webhookSecretEnv} {
		if d.getenv(name) == "" {
			fprintf(stderr, "webhooks: %s is not set\n", name)
			return 1
		}
	}
	app, err := integrations.NewApp(d.getenv(appIDEnv), []byte(d.getenv(appPrivateKeyEnv)))
	if err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	// The mapping from an installation to its tenant lives in the database. The process opens it as the
	// application role, with the start gate of the api role, and holds no tenant data (ADR-0101).
	db, err := applicationDB(ctx, d, "webhooks")
	if err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(webhookDBConns)
	if err := d.requireInstallations(ctx, db); err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	logger, tel, stop, err := observe(ctx, stderr, d, "ipso-webhooks")
	if err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	defer stop()
	cfg := integrations.Config{
		App:           app,
		WebhookSecret: []byte(d.getenv(webhookSecretEnv)),
		Logger:        logger,
		Telemetry:     tel,
		Tenants: func(ctx context.Context, installation int64) (uuid.UUID, bool, error) {
			return d.installationTenant(ctx, db, installation)
		},
		Unbind: func(ctx context.Context, installation int64) (uuid.UUID, bool, error) {
			return d.unbindInstallation(ctx, db, installation)
		},
	}
	if path := d.getenv(gatewayConfigEnv); path != "" {
		if err := gatewayHooks(db, path, logger, &cfg); err != nil {
			fprintf(stderr, "webhooks: %v\n", err)
			return 1
		}
	}
	address := d.getenv(listenAddrEnv)
	if address == "" {
		address = defaultListen
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	err = d.serve(ctx, listener, cfg)
	if err != nil {
		fprintf(stderr, "webhooks: %v\n", err)
		return 1
	}
	return 0
}

// buildGateway reads the LLM gateway YAML configuration and constructs a Gateway backed by the tenant
// budget ledger in PostgreSQL. A route key comes from the IPSO_LLM_ variable the route names, and no
// error here carries one.
func buildGateway(db *sql.DB, path string, log *slog.Logger) (*llmgw.Gateway, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", gatewayConfigEnv, err)
	}
	defer func() { _ = file.Close() }()
	parsed, err := llmgw.ParseConfig(file)
	if err != nil {
		return nil, err
	}
	return llmgw.New(parsed, llmgw.PGLedger{DB: db}, nil, log)
}

// gatewayHooks builds the LLM gateway from the configuration file once and sets the hooks that call a model:
// the one that turns the discussion of a merged pull request into decision proposals (ADR-0103) for a tenant
// that opted in to extraction (ADR-0222), and the advisory checks of an open pull request in a repository the
// tenant opted in (ADR-0174). Both share the gateway, so a tenant has one monthly budget. A route key comes from
// the IPSO_LLM_ variable the route names, and no error here carries one.
func gatewayHooks(db *sql.DB, path string, log *slog.Logger, cfg *integrations.Config) error {
	gateway, err := buildGateway(db, path, log)
	if err != nil {
		return err
	}
	cfg.ExtractionEnabled = func(ctx context.Context, tenant uuid.UUID) (bool, error) {
		return llmgw.ExtractsDecisions(ctx, db, tenant)
	}
	cfg.OnMerged = proposals.OnMerged(db, gateway, log)
	cfg.AdvisoryEnabled = func(ctx context.Context, tenant uuid.UUID, repo string) (bool, error) {
		return llmgw.AdvisesRepository(ctx, db, tenant, repo)
	}
	cfg.OnPullRequest = proposals.OnPullRequest(db, gateway, log)
	return nil
}

// installConnectorKey parses IPSO_CONNECTOR_KEK when it is set and clears the process key when it is not.
// A value that is not 32 bytes stops the process. The key is not logged.
func installConnectorKey(getenv func(string) string) error {
	raw := getenv(connectorKeyEnv)
	if raw == "" {
		eehooks.SetConnectorKey(nil)
		return nil
	}
	key, err := trackers.ParseKey(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", connectorKeyEnv, err)
	}
	eehooks.SetConnectorKey(key)
	return nil
}

// buildAPIGateway builds the gateway and model call the tracker webhook uses when a gateway file is set.
// That call only extracts decisions from tickets, so it asks for the opt-in of the tenant before each route (ADR-0222).
func buildAPIGateway(db *sql.DB, path string, log *slog.Logger) (*llmgw.Gateway, eehooks.CompleteFunc, error) {
	gateway, err := buildGateway(db, path, log)
	if err != nil {
		return nil, nil, err
	}
	return gateway, func(ctx context.Context, tenant uuid.UUID, system, user string, maxTokens int) (string, string, error) {
		answer, err := gateway.Complete(ctx, llmgw.Request{Tenant: tenant, System: system, User: user, MaxTokens: maxTokens, Allowed: proposals.OptedIn(db, tenant)})
		if err != nil {
			return "", "", err
		}
		return answer.Text, answer.Model, nil
	}, nil
}

func runTasksCmd(ctx context.Context, stderr io.Writer, d deps) int {
	for _, name := range []string{runTaskHMACEnv, runTaskBundleEnv, runTaskDigestEnv, runTaskPublicKeyEnv} {
		if d.getenv(name) == "" {
			fprintf(stderr, "runtasks: %s is not set\n", name)
			return 1
		}
	}
	bundle, err := d.loadBundle(d.getenv(runTaskBundleEnv), d.getenv(runTaskDigestEnv), d.getenv(runTaskPublicKeyEnv))
	if err != nil {
		fprintf(stderr, "runtasks: %v\n", err)
		return 1
	}
	address := d.getenv(listenAddrEnv)
	if address == "" {
		address = defaultListen
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		fprintf(stderr, "runtasks: %v\n", err)
		return 1
	}
	var planHosts []string
	if hosts := d.getenv(runTaskPlanHostsEnv); hosts != "" {
		planHosts = strings.Split(hosts, ",")
	}
	logger, tel, stop, err := observe(ctx, stderr, d, "ipso-runtasks")
	if err != nil {
		fprintf(stderr, "runtasks: %v\n", err)
		return 1
	}
	defer stop()
	err = d.runTasks(ctx, listener, integrations.RunTaskConfig{
		HMACKey:   []byte(d.getenv(runTaskHMACEnv)),
		Bundle:    bundle,
		Env:       d.getenv(runTaskPolicyEnv),
		APIHost:   d.getenv(runTaskHostEnv),
		PlanHosts: planHosts,
		Logger:    logger,
		Telemetry: tel,
	})
	if err != nil {
		fprintf(stderr, "runtasks: %v\n", err)
		return 1
	}
	return 0
}

func fprintln(w io.Writer, a ...any) {
	_, _ = fmt.Fprintln(w, a...)
}

func fprintf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
