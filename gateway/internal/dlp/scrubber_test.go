package dlp

import (
	"strings"
	"testing"
)

func TestScrubRedactsCanaryAndVaultCredentials(t *testing.T) {
	raw := []byte(`{"note":"CANARY_SECRET_99481","user":"v-kubernetes-customers-1234","pw":"ephemeral-secret-pw"}`)
	out, redacted := Scrub(raw, []string{"ephemeral-secret-pw"})
	if !redacted {
		t.Fatal("expected payload to be redacted")
	}
	s := string(out)
	for _, forbidden := range []string{"CANARY_SECRET_99481", "v-kubernetes-customers-1234", "ephemeral-secret-pw"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("expected %q to be scrubbed from %s", forbidden, s)
		}
	}
}

func TestScrubLeavesCleanPayloadUntouched(t *testing.T) {
	raw := []byte(`{"email":"elena.p@northwind.example","tier":"enterprise"}`)
	out, redacted := Scrub(raw, []string{"ephemeral-secret-pw"})
	if redacted || string(out) != string(raw) {
		t.Fatalf("expected clean payload untouched, got redacted=%v out=%s", redacted, out)
	}
}
