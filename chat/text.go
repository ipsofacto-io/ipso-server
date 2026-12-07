package chat

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// WaiverNotice is one undelivered waiver notice. The text names the decision, the offset, and the
// ticket. It does not name a person, a reason, or a URL.
type WaiverNotice struct {
	ID       uuid.UUID
	Decision uuid.UUID
	Days     int
	Ticket   string
}

// PremiseNotice is one open premise reason. The text names the decision and the premise id, and says so when a
// model gave the reason: Model and PromptVersion are set for a prompt probe only (ADR-0179).
type PremiseNotice struct {
	ID            uuid.UUID
	Decision      uuid.UUID
	Premise       string
	Model         string
	PromptVersion string
}

// labelWord is what a model id or a prompt version may hold to be written into a message. Anything else, which a
// channel could read as markup or a mention, is left out of the label.
var labelWord = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,200}$`)

// modelLabel is the AI-generated mark of a line (ADR-0152), or nothing for a reason no model gave.
func modelLabel(model, prompt string) string {
	switch {
	case model == "" && prompt == "":
		return ""
	case labelWord.MatchString(model) && labelWord.MatchString(prompt):
		return " (AI-generated: " + model + ", prompt " + prompt + ")"
	default:
		return " (AI-generated)"
	}
}

// WaiverDigest formats at most LineLimit notices. The ids are the ones the text includes.
func WaiverDigest(lines []WaiverNotice) (string, []uuid.UUID) {
	var b strings.Builder
	var ids []uuid.UUID
	for _, line := range lines {
		if len(ids) == LineLimit {
			break
		}
		phrase, ok := expiryPhrase(line.Days)
		if !ok || line.ID == uuid.Nil || line.Decision == uuid.Nil || !plainText(line.Ticket, 200) {
			continue
		}
		if len(ids) == 0 {
			b.WriteString("Waiver notices\n")
		}
		fmt.Fprintf(&b, "decision %s %s, ticket %s\n", line.Decision, phrase, line.Ticket)
		ids = append(ids, line.ID)
	}
	return b.String(), ids
}

// PremiseDigest formats at most LineLimit open reasons. The ids are the ones the text includes.
func PremiseDigest(lines []PremiseNotice) (string, []uuid.UUID) {
	var b strings.Builder
	var ids []uuid.UUID
	for _, line := range lines {
		if len(ids) == LineLimit {
			break
		}
		if line.ID == uuid.Nil || line.Decision == uuid.Nil || !plainText(line.Premise, 128) || strings.Contains(line.Premise, " ") {
			continue
		}
		if len(ids) == 0 {
			b.WriteString("Premise failures\n")
		}
		fmt.Fprintf(&b, "decision %s premise %s%s\n", line.Decision, line.Premise, modelLabel(line.Model, line.PromptVersion))
		ids = append(ids, line.ID)
	}
	return b.String(), ids
}

func expiryPhrase(days int) (string, bool) {
	switch days {
	case 14:
		return "expires in 14 days", true
	case 3:
		return "expires in 3 days", true
	case 0:
		return "expires today", true
	default:
		return "", false
	}
}
