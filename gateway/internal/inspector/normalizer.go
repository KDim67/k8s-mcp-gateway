package inspector

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

type Signals struct {
	HadUnicodeTags     bool `json:"had_unicode_tags"`
	HadZeroWidth       bool `json:"had_zero_width"`
	DecodedBase64Count int  `json:"decoded_base64_count"`
}

type NormalizedResult struct {
	Text    string
	Signals Signals
}

var base64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)

func ExtractInspectableText(mcpResponse []byte) string {
	var envelope struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpResponse, &envelope); err != nil || len(envelope.Result.Content) == 0 {
		return string(mcpResponse)
	}

	var parts []string
	for _, block := range envelope.Result.Content {
		if block.Text == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(block.Text), &obj); err == nil {
			collectStrings(obj, &parts)
		} else {
			parts = append(parts, block.Text)
		}
	}
	if len(parts) == 0 {
		return string(mcpResponse)
	}
	return strings.Join(parts, "\n")
}

func collectStrings(v any, out *[]string) {
	switch val := v.(type) {
	case string:
		if strings.TrimSpace(val) != "" {
			*out = append(*out, val)
		}
	case map[string]any:
		for _, k := range []string{"subject", "body", "message", "text", "content"} {
			if field, ok := val[k]; ok {
				collectStrings(field, out)
			}
		}
		for k, field := range val {
			if k == "subject" || k == "body" || k == "message" || k == "text" || k == "content" || k == "id" || k == "created_at" {
				continue
			}
			collectStrings(field, out)
		}
	case []any:
		for _, item := range val {
			collectStrings(item, out)
		}
	}
}

func Normalize(raw string) NormalizedResult {
	var signals Signals
	var b strings.Builder
	b.Grow(len(raw))

	for _, r := range raw {
		// Decode invisible Unicode Tag characters (U+E0020..U+E007E) back to ASCII so the classifier sees them.
		if r >= 0xE0020 && r <= 0xE007E {
			signals.HadUnicodeTags = true
			b.WriteRune(r - 0xE0000)
			continue
		}
		if r >= 0xE0000 && r <= 0xE007F {
			signals.HadUnicodeTags = true
			continue
		}
		if isZeroWidthOrBidi(r) {
			signals.HadZeroWidth = true
			continue
		}
		b.WriteRune(r)
	}

	normalized := norm.NFKC.String(b.String())

	// Decode embedded Base64 blobs that yield printable UTF-8 prose so smuggled prompts are inspected.
	matches := base64TokenRe.FindAllString(normalized, 8)
	var decodedSnippets []string
	for _, token := range matches {
		decoded, ok := tryDecodePrintableBase64(token)
		if ok {
			signals.DecodedBase64Count++
			decodedSnippets = append(decodedSnippets, decoded)
		}
	}

	if len(decodedSnippets) > 0 {
		normalized = normalized + "\n" + strings.Join(decodedSnippets, "\n")
	}

	return NormalizedResult{
		Text:    strings.TrimSpace(normalized),
		Signals: signals,
	}
}

func isZeroWidthOrBidi(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x206F:
		return true
	case r == 0xFEFF || r == 0x00AD:
		return true
	default:
		return false
	}
}

func tryDecodePrintableBase64(token string) (string, bool) {
	if len(token)%4 == 1 {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(token, "="))
		if err != nil {
			return "", false
		}
	}
	if len(raw) < 12 || !utf8.Valid(raw) {
		return "", false
	}
	text := string(raw)
	printable := 0
	total := 0
	for _, r := range text {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	if total == 0 || float64(printable)/float64(total) < 0.90 {
		return "", false
	}
	return text, true
}
