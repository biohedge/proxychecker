package node

import "testing"

func TestDisplayCountryFlags(t *testing.T) {
	if got := Display("🇩🇪 Germany 🇫🇮\x1b\n"); got != "[DE] Germany [FI]" {
		t.Fatalf("unexpected label: %q", got)
	}
}
