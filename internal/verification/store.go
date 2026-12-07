package verification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// Run is the CI run an upload came from. The signed CI token names it and the body never does, so
// whoever uploads cannot attribute a verdict to another repository, commit or run. Repo is the
// repository name in lowercase, as the registry keeps it.
type Run struct {
	Installation int64
	RepositoryID int64
	Repo         string
	RunID        int64
	RunAttempt   int
	SHA          string
	Ref          string
	Event        string
	WorkflowRef  string
}

// Stored says what Store did.
type Stored struct {
	ID       uuid.UUID
	Verdicts int
	// Created is false when the same run had already uploaded the same content, and nothing was added.
	Created bool
}

// Store writes one upload and its verdicts in one transaction as the application role, with ipso.tenant
// set to tenant, so row-level security lets it write that tenant's rows and no other's. The upload is
// unique by tenant, repository, run, attempt and content digest: a repeat inserts nothing and returns
// the first upload. The tenant must come from the installation mapping (ADR-0101), because Store trusts it.
// A new upload with a verdict for an llm-advisory check is refused whole with ErrInvalid (ADR-0178).
func Store(ctx context.Context, db *sql.DB, tenant uuid.UUID, run Run, up Upload) (Stored, error) {
	if db == nil || tenant == uuid.Nil {
		return Stored{}, errors.New("store: a database and a tenant are required")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Stored{}, reduce("store: begin", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('ipso.tenant', $1, true)`, tenant.String()); err != nil {
		return Stored{}, reduce("store: set the tenant", err)
	}

	sourceKind := up.SourceKind
	if sourceKind != "live" {
		sourceKind = "change"
	}
	var id uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO verification.upload
		  (tenant_id, installation_id, repository_id, repo, run_id, run_attempt, sha, ref, event_name, workflow_ref,
		   check_name, env, source_kind, ipso_version, evaluated_at, build_sha256, sarif_sha256, evidence, content_sha256)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18::jsonb, $19)
		ON CONFLICT ON CONSTRAINT upload_once DO NOTHING
		RETURNING id`,
		tenant, run.Installation, run.RepositoryID, run.Repo, run.RunID, run.RunAttempt, run.SHA, run.Ref, run.Event,
		run.WorkflowRef, up.Check, up.Env, sourceKind, up.IpsoVersion, up.EvaluatedAt, up.BuildSHA256, up.SarifSHA256,
		string(up.Evidence), up.Digest).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A new statement under read committed sees the row that made the insert wait and conflict.
		if err := tx.QueryRowContext(ctx, `
			SELECT id FROM verification.upload
			WHERE tenant_id = $1 AND repository_id = $2 AND run_id = $3 AND run_attempt = $4 AND content_sha256 = $5`,
			tenant, run.RepositoryID, run.RunID, run.RunAttempt, up.Digest).Scan(&id); err != nil {
			return Stored{}, reduce("store: read the first upload", err)
		}
		return Stored{ID: id, Verdicts: len(up.Verdicts)}, nil
	case err != nil:
		return Stored{}, reduce("store: insert the upload", err)
	}

	if len(up.Verdicts) > 0 {
		n := len(up.Verdicts)
		decisions, slugs, indexes := make([]string, n), make([]string, n), make([]int32, n)
		modes, results, violations := make([]string, n), make([]string, n), make([]int32, n)
		models, promptVersions := make([]string, n), make([]string, n)
		fingerprints := make([][]string, n)
		for i, v := range up.Verdicts {
			decisions[i], slugs[i], indexes[i] = v.DecisionID, v.Slug, int32(v.CheckIndex)
			modes[i], results[i], violations[i] = v.Mode, v.Result, int32(v.Violations)
			models[i], promptVersions[i] = v.ModelID, v.PromptVersion
			// An empty list and not null, because the statement takes the elements of each entry.
			fingerprints[i] = []string{}
			if v.Fingerprints != nil {
				fingerprints[i] = v.Fingerprints
			}
		}
		if err := refuseAdvisoryChecks(ctx, tx, decisions, slugs, indexes); err != nil {
			return Stored{}, err
		}
		digests, err := json.Marshal(fingerprints)
		if err != nil {
			return Stored{}, reduce("store: encode the fingerprints", err)
		}
		// The digests of the verdicts are one JSON list of lists, in the order of the other arrays. A verdict
		// with none gets null and not an empty array, as the table's constraint requires.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO verification.verdict
			  (tenant_id, upload_id, decision_id, slug, check_index, mode, result, violations, fingerprints, model_id, prompt_version)
			SELECT $1::uuid, $2::uuid, t.decision_id, t.slug, t.check_index, t.mode, t.result, t.violations,
			       (SELECT array_agg(decode(f.digest, 'hex') ORDER BY f.ord)
			        FROM jsonb_array_elements_text($9::jsonb -> (t.ord - 1)::int) WITH ORDINALITY AS f(digest, ord)),
			       NULLIF(t.model_id, ''), NULLIF(t.prompt_version, '')
			FROM unnest($3::text[], $4::text[], $5::int4[], $6::text[], $7::text[], $8::int4[], $10::text[], $11::text[])
			     WITH ORDINALITY AS t(decision_id, slug, check_index, mode, result, violations, model_id, prompt_version, ord)
			ORDER BY t.ord`,
			tenant, id, decisions, slugs, indexes, modes, results, violations, string(digests), models, promptVersions); err != nil {
			return Stored{}, reduce("store: insert the verdicts", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return Stored{}, reduce("store: commit", err)
	}
	return Stored{ID: id, Verdicts: len(up.Verdicts), Created: true}, nil
}

// refuseAdvisoryChecks returns ErrInvalid when a verdict names the index of an llm-advisory check. Only the
// server writes the verdict of such a check, in a table of its own, so an upload has no source for one
// (ADR-0174, ADR-0178). The checks are those of the version in force when the upload is stored, never ones the
// report states. A verdict names the decision whose body holds its EDR id, or its slug when the body holds no
// id. The three slices run in step.
func refuseAdvisoryChecks(ctx context.Context, tx *sql.Tx, decisions, slugs []string, indexes []int32) error {
	var advisory bool
	// Each of the two joins is on equalities alone, so that it can be hashed. One join with an OR over the two
	// ways of naming a decision compares every verdict with every advisory check, which takes minutes when
	// both run into the thousands.
	if err := tx.QueryRowContext(ctx, `
		WITH advisory AS (
		  SELECT coalesce(d.body->>'id', '') AS id, d.body->>'slug' AS slug, (c.ord - 1)::int4 AS check_index
		  FROM registry.decision_version d
		  CROSS JOIN LATERAL jsonb_array_elements(d.body->'checks') WITH ORDINALITY AS c(item, ord)
		  WHERE d.tenant_id = ipso.current_tenant()
		    AND d.valid_period @> now()
		    AND d.body @> '{"checks": [{"engine": "llm-advisory"}]}'
		    AND c.item->>'engine' = 'llm-advisory'
		), named AS (
		  SELECT * FROM unnest($1::text[], $2::text[], $3::int4[]) AS t(decision_id, slug, check_index)
		)
		SELECT EXISTS (SELECT 1 FROM named n JOIN advisory a ON a.id = n.decision_id AND a.check_index = n.check_index)
		    OR EXISTS (SELECT 1 FROM named n JOIN advisory a ON a.id = '' AND a.slug = n.slug AND a.check_index = n.check_index)`,
		decisions, slugs, indexes).Scan(&advisory); err != nil {
		return reduce("store: read the advisory checks", err)
	}
	if advisory {
		return invalid("a verdict names the index of an llm-advisory check")
	}
	return nil
}

// reduce keeps the operation and the class of the cause and drops the rest of err's text. A database
// message can quote the value that failed it, and an upload is content from a runner. The table and the
// constraint are names of the schema and are kept.
func reduce(operation string, err error) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		out := fmt.Sprintf("%s: SQLSTATE %s", operation, pgErr.Code)
		if pgErr.TableName != "" {
			out += " on " + pgErr.SchemaName + "." + pgErr.TableName
		}
		if pgErr.ConstraintName != "" {
			out += " (" + pgErr.ConstraintName + ")"
		}
		return errors.New(out)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: timed out", operation)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: canceled", operation)
	default:
		return fmt.Errorf("%s: failed", operation)
	}
}
