package proposals

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// maxPremiseTextBytes bounds the text of one document, about 8,000 tokens. A longer document is refused and
// never cut, so a verdict always rests on the whole of it (ADR-0179).
const maxPremiseTextBytes = 32 << 10

// Why a fetched document cannot be judged. Each is a fixed word that holds nothing of the document.
const (
	premiseClassMediaType = "media type"
	premiseClassCharset   = "charset"
	premiseClassEmpty     = "empty document"
	premiseClassTooLong   = "document too long"
)

// unreadElements hold nothing a reader of the page sees.
var unreadElements = map[string]bool{"script": true, "style": true, "noscript": true, "template": true}

// inlineElements do not end a word, so end-<b>of</b>-life stays one.
var inlineElements = map[string]bool{
	"a": true, "abbr": true, "b": true, "bdi": true, "bdo": true, "cite": true, "code": true, "data": true,
	"del": true, "dfn": true, "em": true, "font": true, "i": true, "ins": true, "kbd": true, "label": true,
	"mark": true, "q": true, "s": true, "samp": true, "small": true, "span": true, "strong": true, "sub": true,
	"sup": true, "time": true, "u": true, "var": true, "wbr": true,
}

// premiseText returns the text of a fetched document, with every run of white space as one space, or the class of
// what keeps it from being judged. HTML loses its markup, its attributes and the content of scripts and styles.
// Style sheets are not applied, so text a page hides is read like any other: the document is untrusted as a whole.
// Other text types and JSON are read as they are.
func premiseText(body []byte, mediaType, charset string) (string, string) {
	markup := mediaType == "text/html" || mediaType == "application/xhtml+xml"
	if !markup && mediaType != "application/json" && !strings.HasPrefix(mediaType, "text/") {
		return "", premiseClassMediaType
	}
	if (charset != "" && charset != "utf-8" && charset != "us-ascii") || !utf8.Valid(body) {
		return "", premiseClassCharset
	}
	body = bytes.TrimPrefix(body, []byte("\ufeff"))
	text := string(body)
	if markup {
		text = visibleText(body)
	}
	text = collapseSpace(text)
	switch {
	case text == "":
		return "", premiseClassEmpty
	case len(text) > maxPremiseTextBytes:
		return "", premiseClassTooLong
	}
	return text, ""
}

// collapseSpace writes every run of white space as one space and trims both ends.
func collapseSpace(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// visibleText reads the text tokens of an HTML document outside the unread elements. An unread element that never
// ends takes the rest of the document with it, which leaves less to judge and never more.
func visibleText(body []byte) string {
	tokens := html.NewTokenizer(bytes.NewReader(body))
	var out strings.Builder
	unread := 0
	for {
		switch kind := tokens.Next(); kind {
		case html.ErrorToken:
			return out.String()
		case html.TextToken:
			if unread == 0 {
				out.Write(tokens.Text())
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, _ := tokens.TagName()
			if unreadElements[string(name)] {
				// HTML ignores the slash of <script/>, so a self-closing one opens the element too.
				if kind != html.EndTagToken {
					unread++
				} else if unread > 0 {
					unread--
				}
			}
			if !inlineElements[string(name)] {
				out.WriteByte(' ')
			}
		}
	}
}
