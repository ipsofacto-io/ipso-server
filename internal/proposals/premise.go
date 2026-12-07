package proposals

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	// PremisePromptVersion names the prompt a premise evaluation was made with (ADR-0179).
	PremisePromptVersion = "premise-prompt-v4"
	// maxPremiseTokens bounds an answer of a quote of 512 bytes and one word.
	maxPremiseTokens = 256
	// maxPremiseQuoteBytes is the longest quote an evaluation keeps, the cap of ADR-0158.
	maxPremiseQuoteBytes = 512
)

//go:embed prompts/premise-prompt-v4.txt
var premisePrompt string

// The words the model may answer.
const (
	premiseHolds       = "holds"
	premiseDoesNotHold = "does_not_hold"
	premiseUnclear     = "unclear"
)

// Why an answer is not a verdict. Each is a fixed word that holds nothing of the answer or of the document.
const (
	premiseClassStatement  = "statement"
	premiseClassAnswer     = "answer"
	premiseClassUnclear    = "unclear"
	premiseClassUngrounded = "ungrounded"
)

// Results of a prompt probe, the results of every premise probe (ADR-0053).
const (
	PremisePass  = "pass"
	PremiseFail  = "fail"
	PremiseError = "error"
)

// PremiseDocument is a fetched document as the probe returned it: the bytes, and the media type and charset the
// host declared. All of it is untrusted.
type PremiseDocument struct {
	Body      []byte
	MediaType string
	Charset   string
}

// PremiseVerdict is what a prompt probe found. A pass or a fail carries the quote the answer rests on, which is in
// the text of the document word for word. An error carries no quote, and Class says why in a fixed word. Model is
// set whenever a model answered.
type PremiseVerdict struct {
	Result string
	Class  string
	Quote  string
	Model  string
}

// premiseSchema uses only type, enum, required and additionalProperties, which every route applies. The quote comes
// first, so the model finds the passage before it judges, and the text is written out because a Go map would put the
// keys in alphabetical order.
var premiseSchema = json.RawMessage(fmt.Sprintf(
	`{"type":"object","properties":{"quote":{"type":"string"},"answer":{"type":"string","enum":[%q,%q,%q]}},"required":["quote","answer"],"additionalProperties":false}`,
	premiseHolds, premiseDoesNotHold, premiseUnclear))

// JudgePremise asks the model whether the document still supports the statement (ADR-0179). The statement and the
// text of the document are redacted before they are sent, between data markers, with a canary in the instructions.
// Only an answer of holds or does_not_hold whose quote is in the redacted text word for word becomes a pass or a
// fail. A document that cannot be read is not sent. Everything else is an error verdict: a canary in the answer, an
// answer of another shape, unclear, and a quote that is empty, too long, not in the text, or that addresses a model.
// The returned error is set only when the model could not be asked, and the verdict then has no model.
func JudgePremise(ctx context.Context, complete SchemaCompleteFunc, statement string, doc PremiseDocument) (PremiseVerdict, error) {
	refuse := func(class, model string) PremiseVerdict {
		return PremiseVerdict{Result: PremiseError, Class: class, Model: model}
	}
	statement = collapseSpace(Redact(statement))
	if statement == "" {
		return refuse(premiseClassStatement, ""), nil
	}
	text, class := premiseText(doc.Body, doc.MediaType, doc.Charset)
	if class != "" {
		return refuse(class, ""), nil
	}
	text = collapseSpace(Redact(text))

	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(struct {
		Statement string `json:"statement"`
		Document  string `json:"document"`
	}{statement, text}); err != nil {
		return refuse(premiseClassAnswer, ""), err
	}
	nonce, err := randomHex()
	if err != nil {
		return refuse(premiseClassAnswer, ""), err
	}
	canary, err := randomHex()
	if err != nil {
		return refuse(premiseClassAnswer, ""), err
	}
	marker := "DATA-" + nonce
	user := marker + "\n" + strings.TrimSuffix(payload.String(), "\n") + "\n" + marker
	answer, err := complete(ctx, premisePrompt+" CANARY-"+canary+"\n", user, maxPremiseTokens, premiseSchema)
	if err != nil {
		return refuse(premiseClassAnswer, ""), err
	}
	// An answer with no model id cannot be attributed, so nothing of it is kept.
	model := answer.Model
	if strings.TrimSpace(model) == "" || len(model) > maxModelIDBytes || strings.IndexFunc(model, unicode.IsControl) >= 0 {
		return refuse(premiseClassAnswer, ""), nil
	}
	if strings.Contains(strings.ToLower(answer.Text), canary[:16]) {
		return refuse(premiseClassAnswer, model), nil
	}
	quote, word, err := parsePremiseAnswer(answer.Text)
	if err != nil {
		return refuse(premiseClassAnswer, model), nil
	}
	if word == premiseUnclear {
		return refuse(premiseClassUnclear, model), nil
	}
	quote = collapseSpace(quote)
	if quote == "" || len(quote) > maxPremiseQuoteBytes || !strings.Contains(text, quote) || suspicious(quote) {
		return refuse(premiseClassUngrounded, model), nil
	}
	result := PremisePass
	if word == premiseDoesNotHold {
		result = PremiseFail
	}
	return PremiseVerdict{Result: result, Quote: quote, Model: model}, nil
}

// parsePremiseAnswer reads the answer by hand, so a repeated key, a key of another name or trailing text is
// refused rather than merged by a decoder.
func parsePremiseAnswer(text string) (quote, word string, err error) {
	if len(text) > maxOutputBytes {
		return "", "", errors.New("the answer is too large")
	}
	decoder := json.NewDecoder(strings.NewReader(unfence(text)))
	if err := delim(decoder, '{'); err != nil {
		return "", "", err
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return "", "", err
		}
		key, _ := token.(string)
		if seen[key] {
			return "", "", errors.New("a key is repeated")
		}
		seen[key] = true
		value, err := decoder.Token()
		if err != nil {
			return "", "", err
		}
		// Token and not Decode, which would read null as an empty string.
		written, ok := value.(string)
		if !ok {
			return "", "", errors.New("a value is not a string")
		}
		switch key {
		case "quote":
			quote = written
		case "answer":
			word = written
		default:
			return "", "", errors.New("a key is not asked for")
		}
	}
	if err := delim(decoder, '}'); err != nil {
		return "", "", err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", "", errors.New("it holds more than one JSON value")
	}
	if len(seen) != 2 || (word != premiseHolds && word != premiseDoesNotHold && word != premiseUnclear) {
		return "", "", errors.New("it does not hold a quote and one of the three words")
	}
	return quote, word, nil
}
