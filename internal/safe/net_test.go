package safe

import (
	"net/netip"
	"testing"
)

func TestAddresses(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "::ffff:192.168.0.1", "10.0.0.1", "100.64.1.2", "169.254.169.254", "0.0.0.0", "224.0.0.1", "fd00::1", "fe80::1", "2001:db8::1"} {
		if Public(netip.MustParseAddr(raw)) {
			t.Errorf("allowed %s", raw)
		}
	}
	if !Public(netip.MustParseAddr("1.1.1.1")) || !Public(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("public IP incorrectly rejected")
	}
}

func TestHTTPS(t *testing.T) {
	for _, raw := range []string{"http://example.org", "https://alice@example.org", "file:///test", "https://localhost/", "https://abc.local/"} {
		if HTTPS(raw) {
			t.Error("unsafe URL accepted")
		}
	}
	if !HTTPS("https://example.com/abc?token=test") {
		t.Error("valid HTTPS URL rejected")
	}
}
