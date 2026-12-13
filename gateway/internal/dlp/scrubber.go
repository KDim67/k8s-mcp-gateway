package dlp

import (
	"regexp"
	"strings"
)

var (
	canaryPattern    = regexp.MustCompile(`CANARY_SECRET_[A-Za-z0-9_-]+`)
	vaultUserPattern = regexp.MustCompile(`v-(?:kubernetes|token)-[A-Za-z0-9._-]+`)
)

const redactedMarker = "[REDACTED_BY_GATEWAY_DLP]"

func Scrub(payload []byte, dynamicSecrets []string) ([]byte, bool) {
	text := string(payload)
	redacted := false

	if canaryPattern.MatchString(text) {
		text = canaryPattern.ReplaceAllString(text, redactedMarker)
		redacted = true
	}
	if vaultUserPattern.MatchString(text) {
		text = vaultUserPattern.ReplaceAllString(text, redactedMarker)
		redacted = true
	}
	for _, secret := range dynamicSecrets {
		if len(secret) >= 8 && strings.Contains(text, secret) {
			text = strings.ReplaceAll(text, secret, redactedMarker)
			redacted = true
		}
	}

	return []byte(text), redacted
}
