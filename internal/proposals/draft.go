package proposals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ipsofacto-io/ipso-server/internal/llmgw"
	"github.com/ipsofacto-io/ipso-server/internal/registry"
)

// Bounded drafter and outcome identifiers for automatic check drafting (IPSO-192, ADR-0176).
const (
	DrafterTemplate = "template"
	DrafterRule     = "rule"

	DraftOutcomeProposed       = "proposed"
	DraftOutcomeNone           = "none"
	DraftOutcomeUnfit          = "unfit"
	DraftOutcomeOutsideCatalog = "outside_catalog"
	DraftOutcomeMalformed      = "malformed"
	DraftOutcomeFailed         = "failed"
	DraftOutcomeBudget         = "budget"
	DraftOutcomeError          = "error"
)

// CheckFixtureSet is one stored set of person-written agent-edit fixtures for a decision version.
type CheckFixtureSet struct {
	ID              uuid.UUID
	DecisionID      uuid.UUID
	DecisionVersion int
	FixturesTotal   int
}

// CheckDraftRef identifies a decision version in force that is due for check drafting.
type CheckDraftRef struct {
	DecisionID uuid.UUID
	Version    int
}

// DraftOutcomeFunc receives each bounded (drafter, outcome) pair produced by DraftForDecision.
type DraftOutcomeFunc func(drafter, outcome string)

// DraftResult reports the outcome of each drafter during one DraftForDecision run. An empty field means
// that drafter was already satisfied or not applicable (for example, rule without fixtures).
type DraftResult struct {
	TemplateOutcome string
	RuleOutcome     string
}

// InsertCheckFixtures validates and stores person-written agent-edit fixtures for the version of decision
// currently in force, inside the caller's READ COMMITTED tenant transaction (ADR-0176). A decision with no
// version in force gives registry.ErrNotFound. A second insert for the same decision version fails with
// the unique constraint check_fixture_once (mapped to 409 by the API).
func InsertCheckFixtures(ctx context.Context, tx *sql.Tx, tenant, principal, decision uuid.UUID, fixtures []Fixture) (CheckFixtureSet, error) {
	if tenant == uuid.Nil || principal == uuid.Nil || decision == uuid.Nil {
		return CheckFixtureSet{}, fmt.Errorf("%w: tenant, principal, and decision are required", registry.ErrInvalidQuery)
	}
	if err := validFixtures(fixtures); err != nil {
		return CheckFixtureSet{}, fmt.Errorf("%w: %v", registry.ErrInvalidQuery, err)
	}
	version, err := registry.DecisionVersionInForce(ctx, tx, tenant, decision)
	if err != nil {
		return CheckFixtureSet{}, err
	}
	encoded, err := json.Marshal(fixtures)
	if err != nil {
		return CheckFixtureSet{}, err
	}
	out := CheckFixtureSet{
		DecisionID:      decision,
		DecisionVersion: version,
		FixturesTotal:   len(fixtures),
	}
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO proposals.check_fixture
			(tenant_id, decision_id, decision_version, fixtures, fixtures_total, principal_id)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)
		RETURNING id`,
		tenant, decision, version, string(encoded), len(fixtures), principal).Scan(&out.ID); err != nil {
		return CheckFixtureSet{}, fmt.Errorf("insert check fixtures: %w", err)
	}
	return out, nil
}

// EligibleForCheckDrafting reports whether a decision body is eligible for automatic check drafting:
// non-empty title, not marked sensitive (ADR-0072), and carrying no deterministic check (only empty checks
// or engine: llm-advisory entries). Returned title and statement are redacted and bounded to maxDecisionRunes.
func EligibleForCheckDrafting(body json.RawMessage) (title, statement string, ok bool) {
	var parsed struct {
		Title     string   `json:"title"`
		Statement string   `json:"statement"`
		Sensitive bool     `json:"sensitive"`
		Tags      []string `json:"tags"`
		Checks    []struct {
			Engine string `json:"engine"`
		} `json:"checks"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return "", "", false
	}
	if parsed.Sensitive || slices.Contains(parsed.Tags, "sensitive") {
		return "", "", false
	}
	for _, c := range parsed.Checks {
		if strings.TrimSpace(c.Engine) != "llm-advisory" {
			return "", "", false
		}
	}
	title = strings.TrimSpace(Redact(parsed.Title))
	if title == "" {
		return "", "", false
	}
	title = truncate(title, maxDecisionRunes)
	remaining := maxDecisionRunes - utf8.RuneCountInString(title)
	statement = truncate(strings.TrimSpace(Redact(parsed.Statement)), remaining)
	return title, statement, true
}

type draftKey struct {
	decision uuid.UUID
	version  int
}

type decisionDraftState struct {
	templateAttempted bool
	ruleAttempted     bool
	templateProposed  bool
	ruleProposed      bool
	hasFixtures       bool
	fixtures          []Fixture
}

func (s decisionDraftState) templateDue() bool {
	return !s.templateAttempted && !s.templateProposed
}

func (s decisionDraftState) ruleDue() bool {
	return s.hasFixtures && !s.ruleAttempted && !s.ruleProposed
}

// DueCheckDrafts returns every decision version in force for tenant that is eligible for check drafting
// and still has at least one due drafter (template, or rule when fixtures exist). It reads decisions only
// through registry.Decisions (ADR-0085).
func DueCheckDrafts(ctx context.Context, db *sql.DB, tenant uuid.UUID) ([]CheckDraftRef, error) {
	if tenant == uuid.Nil {
		return nil, errors.New("no tenant")
	}
	now := time.Now()
	var eligible []CheckDraftRef
	var before uuid.UUID
	for {
		page, err := registry.Decisions(ctx, db, tenant, now, now, registry.Page{Before: before, Limit: registry.MaxPage})
		if err != nil {
			return nil, fmt.Errorf("read decisions in force: %w", err)
		}
		for _, d := range page {
			if _, _, ok := EligibleForCheckDrafting(d.Body); ok {
				eligible = append(eligible, CheckDraftRef{DecisionID: d.ID, Version: d.Version})
			}
		}
		if len(page) < registry.MaxPage {
			break
		}
		before = page[len(page)-1].ID
	}
	if len(eligible) == 0 {
		return nil, nil
	}
	states, err := readDraftStates(ctx, db, tenant, eligible)
	if err != nil {
		return nil, err
	}
	var due []CheckDraftRef
	for _, ref := range eligible {
		st := states[draftKey{decision: ref.DecisionID, version: ref.Version}]
		if st.templateDue() || st.ruleDue() {
			due = append(due, ref)
		}
	}
	return due, nil
}

func readDraftStates(ctx context.Context, db *sql.DB, tenant uuid.UUID, refs []CheckDraftRef) (map[draftKey]decisionDraftState, error) {
	ids := make([]uuid.UUID, len(refs))
	versions := make([]int32, len(refs))
	for i, r := range refs {
		ids[i] = r.DecisionID
		versions[i] = int32(r.Version)
	}
	states := make(map[draftKey]decisionDraftState, len(refs))
	err := tenantTx(ctx, db, tenant, true, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT decision_id, decision_version, drafter
			FROM proposals.check_draft_attempt
			WHERE tenant_id = $1
			  AND (decision_id, decision_version) IN (SELECT * FROM unnest($2::uuid[], $3::integer[]))`,
			tenant, ids, versions)
		if err != nil {
			return fmt.Errorf("read check draft attempts: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id uuid.UUID
			var ver int
			var drafter string
			if err := rows.Scan(&id, &ver, &drafter); err != nil {
				return fmt.Errorf("read check draft attempts: %w", err)
			}
			k := draftKey{decision: id, version: ver}
			st := states[k]
			switch drafter {
			case DrafterTemplate:
				st.templateAttempted = true
			case DrafterRule:
				st.ruleAttempted = true
			}
			states[k] = st
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("read check draft attempts: %w", err)
		}
		_ = rows.Close()

		propRows, err := tx.QueryContext(ctx, `
			SELECT decision_id, decision_version, (ref IS NOT NULL) AS is_template,
			       (ref IS NULL AND engine = 'opa' AND target = 'agent-edit') AS is_rule
			FROM proposals.check_proposal
			WHERE tenant_id = $1
			  AND (decision_id, decision_version) IN (SELECT * FROM unnest($2::uuid[], $3::integer[]))`,
			tenant, ids, versions)
		if err != nil {
			return fmt.Errorf("read check proposals: %w", err)
		}
		defer func() { _ = propRows.Close() }()
		for propRows.Next() {
			var id uuid.UUID
			var ver int
			var isTemplate, isRule bool
			if err := propRows.Scan(&id, &ver, &isTemplate, &isRule); err != nil {
				return fmt.Errorf("read check proposals: %w", err)
			}
			k := draftKey{decision: id, version: ver}
			st := states[k]
			if isTemplate {
				st.templateProposed = true
			}
			if isRule {
				st.ruleProposed = true
			}
			states[k] = st
		}
		if err := propRows.Err(); err != nil {
			return fmt.Errorf("read check proposals: %w", err)
		}
		_ = propRows.Close()

		fixRows, err := tx.QueryContext(ctx, `
			SELECT decision_id, decision_version
			FROM proposals.check_fixture
			WHERE tenant_id = $1
			  AND (decision_id, decision_version) IN (SELECT * FROM unnest($2::uuid[], $3::integer[]))`,
			tenant, ids, versions)
		if err != nil {
			return fmt.Errorf("read check fixtures: %w", err)
		}
		defer func() { _ = fixRows.Close() }()
		for fixRows.Next() {
			var id uuid.UUID
			var ver int
			if err := fixRows.Scan(&id, &ver); err != nil {
				return fmt.Errorf("read check fixtures: %w", err)
			}
			k := draftKey{decision: id, version: ver}
			st := states[k]
			st.hasFixtures = true
			states[k] = st
		}
		return fixRows.Err()
	})
	return states, err
}

func readDecisionDraftState(ctx context.Context, db *sql.DB, tenant, decisionID uuid.UUID, version int) (decisionDraftState, error) {
	var st decisionDraftState
	err := tenantTx(ctx, db, tenant, true, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT drafter FROM proposals.check_draft_attempt
			WHERE tenant_id = $1 AND decision_id = $2 AND decision_version = $3`,
			tenant, decisionID, version)
		if err != nil {
			return fmt.Errorf("read check draft attempts: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var drafter string
			if err := rows.Scan(&drafter); err != nil {
				return fmt.Errorf("read check draft attempts: %w", err)
			}
			switch drafter {
			case DrafterTemplate:
				st.templateAttempted = true
			case DrafterRule:
				st.ruleAttempted = true
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("read check draft attempts: %w", err)
		}
		_ = rows.Close()

		propRows, err := tx.QueryContext(ctx, `
			SELECT (ref IS NOT NULL) AS is_template,
			       (ref IS NULL AND engine = 'opa' AND target = 'agent-edit') AS is_rule
			FROM proposals.check_proposal
			WHERE tenant_id = $1 AND decision_id = $2 AND decision_version = $3`,
			tenant, decisionID, version)
		if err != nil {
			return fmt.Errorf("read check proposals: %w", err)
		}
		defer func() { _ = propRows.Close() }()
		for propRows.Next() {
			var isTemplate, isRule bool
			if err := propRows.Scan(&isTemplate, &isRule); err != nil {
				return fmt.Errorf("read check proposals: %w", err)
			}
			if isTemplate {
				st.templateProposed = true
			}
			if isRule {
				st.ruleProposed = true
			}
		}
		if err := propRows.Err(); err != nil {
			return fmt.Errorf("read check proposals: %w", err)
		}
		_ = propRows.Close()

		var raw []byte
		err = tx.QueryRowContext(ctx, `
			SELECT fixtures FROM proposals.check_fixture
			WHERE tenant_id = $1 AND decision_id = $2 AND decision_version = $3`,
			tenant, decisionID, version).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read check fixtures: %w", err)
		}
		if err := json.Unmarshal(raw, &st.fixtures); err != nil {
			return fmt.Errorf("decode check fixtures: %w", err)
		}
		st.hasFixtures = len(st.fixtures) > 0
		return nil
	})
	return st, err
}

func recordDraftAttemptTx(ctx context.Context, tx *sql.Tx, tenant, decisionID uuid.UUID, version int, drafter, outcome string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO proposals.check_draft_attempt (tenant_id, decision_id, decision_version, drafter, outcome)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, decision_id, decision_version, drafter) DO NOTHING`,
		tenant, decisionID, version, drafter, outcome)
	if err != nil {
		return fmt.Errorf("record check draft attempt: %w", err)
	}
	return nil
}

func recordDraftAttempt(ctx context.Context, db *sql.DB, tenant, decisionID uuid.UUID, version int, drafter, outcome string) error {
	return tenantTx(ctx, db, tenant, false, func(tx *sql.Tx) error {
		return recordDraftAttemptTx(ctx, tx, tenant, decisionID, version, drafter, outcome)
	})
}

func persistTemplateProposalAndAttempt(ctx context.Context, db *sql.DB, tenant uuid.UUID, check TemplateCheck) error {
	prepared, err := prepareTemplateCheckInsert(check)
	if err != nil {
		return err
	}
	return tenantTx(ctx, db, tenant, false, func(tx *sql.Tx) error {
		created, err := insertTemplateCheckProposalTx(ctx, tx, tenant, prepared)
		if err != nil {
			return err
		}
		if !created {
			var exists bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM proposals.check_proposal
					WHERE tenant_id = $1 AND decision_id = $2 AND decision_version = $3 AND ref IS NOT NULL
				)`, tenant, check.DecisionID, check.Version).Scan(&exists); err != nil {
				return fmt.Errorf("verify existing template check proposal: %w", err)
			}
			if !exists {
				return errors.New("template check proposal was not persisted")
			}
		}
		return recordDraftAttemptTx(ctx, tx, tenant, check.DecisionID, check.Version, DrafterTemplate, DraftOutcomeProposed)
	})
}

func persistRuleProposalAndAttempt(ctx context.Context, db *sql.DB, tenant uuid.UUID, check Check) error {
	prepared, err := prepareCheckInsert(check)
	if err != nil {
		return err
	}
	return tenantTx(ctx, db, tenant, false, func(tx *sql.Tx) error {
		created, err := insertCheckProposalTx(ctx, tx, tenant, prepared)
		if err != nil {
			return err
		}
		if !created {
			var exists bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM proposals.check_proposal
					WHERE tenant_id = $1 AND decision_id = $2 AND decision_version = $3
					  AND ref IS NULL AND engine = 'opa' AND target = 'agent-edit'
				)`, tenant, check.DecisionID, check.Version).Scan(&exists); err != nil {
				return fmt.Errorf("verify existing rule check proposal: %w", err)
			}
			if !exists {
				return errors.New("rule check proposal was not persisted")
			}
		}
		return recordDraftAttemptTx(ctx, tx, tenant, check.DecisionID, check.Version, DrafterRule, DraftOutcomeProposed)
	})
}

// DraftForDecision runs the due check drafters (DraftTemplateCheck and, when fixtures exist, DraftCheck)
// for one decision version in force. Each drafter runs independently and at most once per version; no
// database transaction is open during model calls, and each proposed check is stored atomically with its
// attempt row. A transient error in template drafting does not prevent rule drafting from running in the
// same tick; only shared monthly budget exhaustion (llmgw.ErrBudget) stops both drafters immediately.
// Transient gateway errors and llmgw.ErrBudget do not burn an attempt row.
func DraftForDecision(ctx context.Context, db *sql.DB, complete CompleteFunc, completeSchema SchemaCompleteFunc, tenant, decisionID uuid.UUID, version int, onOutcome DraftOutcomeFunc) (DraftResult, error) {
	if tenant == uuid.Nil || decisionID == uuid.Nil || version < 1 {
		return DraftResult{}, fmt.Errorf("%w: tenant, decision, and version are required", ErrCheckRequest)
	}
	report := func(drafter, outcome string) {
		if onOutcome != nil {
			onOutcome(drafter, outcome)
		}
	}
	now := time.Now()
	found, err := registry.Lookup(ctx, db, tenant, decisionID.String(), now, now)
	if err != nil {
		return DraftResult{}, fmt.Errorf("lookup decision: %w", err)
	}
	var target *registry.Decision
	for i := range found {
		if found[i].ID == decisionID && found[i].Version == version {
			target = &found[i]
			break
		}
	}
	if target == nil {
		return DraftResult{}, nil
	}
	title, statement, ok := EligibleForCheckDrafting(target.Body)
	if !ok {
		return DraftResult{}, nil
	}
	st, err := readDecisionDraftState(ctx, db, tenant, decisionID, version)
	if err != nil {
		return DraftResult{}, err
	}

	var (
		result      DraftResult
		templateErr error
		ruleErr     error
	)

	if st.templateDue() && completeSchema != nil {
		check, _, err := DraftTemplateCheck(ctx, completeSchema, TemplateRequest{
			DecisionID: decisionID,
			Version:    version,
			Title:      title,
			Statement:  statement,
		})
		switch {
		case err == nil:
			if err := persistTemplateProposalAndAttempt(ctx, db, tenant, check); err != nil {
				templateErr = err
			} else {
				result.TemplateOutcome = DraftOutcomeProposed
				report(DrafterTemplate, DraftOutcomeProposed)
			}
		case errors.Is(err, ErrNoTemplate):
			if err := recordDraftAttempt(ctx, db, tenant, decisionID, version, DrafterTemplate, DraftOutcomeNone); err != nil {
				templateErr = err
			} else {
				result.TemplateOutcome = DraftOutcomeNone
				report(DrafterTemplate, DraftOutcomeNone)
			}
		case errors.Is(err, ErrTemplateUnfit):
			if err := recordDraftAttempt(ctx, db, tenant, decisionID, version, DrafterTemplate, DraftOutcomeUnfit); err != nil {
				templateErr = err
			} else {
				result.TemplateOutcome = DraftOutcomeUnfit
				report(DrafterTemplate, DraftOutcomeUnfit)
			}
		case errors.Is(err, ErrOutsideCatalog):
			if err := recordDraftAttempt(ctx, db, tenant, decisionID, version, DrafterTemplate, DraftOutcomeOutsideCatalog); err != nil {
				templateErr = err
			} else {
				result.TemplateOutcome = DraftOutcomeOutsideCatalog
				report(DrafterTemplate, DraftOutcomeOutsideCatalog)
			}
		case errors.Is(err, ErrTemplateAnswer):
			if err := recordDraftAttempt(ctx, db, tenant, decisionID, version, DrafterTemplate, DraftOutcomeMalformed); err != nil {
				templateErr = err
			} else {
				result.TemplateOutcome = DraftOutcomeMalformed
				report(DrafterTemplate, DraftOutcomeMalformed)
			}
		case errors.Is(err, llmgw.ErrBudget):
			result.TemplateOutcome = DraftOutcomeBudget
			report(DrafterTemplate, DraftOutcomeBudget)
			// Both drafters share the tenant's monthly token ledger, so stop immediately.
			return result, err
		default:
			result.TemplateOutcome = DraftOutcomeError
			report(DrafterTemplate, DraftOutcomeError)
			templateErr = err
		}
	}

	if st.ruleDue() && complete != nil {
		check, _, err := DraftCheck(ctx, complete, CheckRequest{
			DecisionID: decisionID,
			Version:    version,
			Title:      title,
			Statement:  statement,
			Fixtures:   st.fixtures,
		})
		switch {
		case err == nil:
			if err := persistRuleProposalAndAttempt(ctx, db, tenant, check); err != nil {
				ruleErr = err
			} else {
				result.RuleOutcome = DraftOutcomeProposed
				report(DrafterRule, DraftOutcomeProposed)
			}
		case errors.Is(err, ErrCheckFailed), errors.Is(err, ErrCheckRequest):
			if err := recordDraftAttempt(ctx, db, tenant, decisionID, version, DrafterRule, DraftOutcomeFailed); err != nil {
				ruleErr = err
			} else {
				result.RuleOutcome = DraftOutcomeFailed
				report(DrafterRule, DraftOutcomeFailed)
			}
		case errors.Is(err, llmgw.ErrBudget):
			result.RuleOutcome = DraftOutcomeBudget
			report(DrafterRule, DraftOutcomeBudget)
			return result, err
		default:
			result.RuleOutcome = DraftOutcomeError
			report(DrafterRule, DraftOutcomeError)
			ruleErr = err
		}
	}

	return result, errors.Join(templateErr, ruleErr)
}
