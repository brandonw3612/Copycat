//go:build darwin

package sysproxy

import "testing"

func TestParseNetworksetupProxyOutput(t *testing.T) {
	sample := `Enabled: Yes
Server: 127.0.0.1
Port: 7890
Authenticated Proxy Enabled: 0
`
	ep := parseNetworksetupProxyOutput(sample)
	if !ep.Enabled || ep.Server != "127.0.0.1" || ep.Port != 7890 {
		t.Fatalf("unexpected parsed endpoint: %#v", ep)
	}
}

func TestParseServiceOrderForDevice(t *testing.T) {
	sample := `An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) *USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en5)

(3) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)
`
	if got := parseServiceOrderForDevice(sample, "en0"); got != "Wi-Fi" {
		t.Fatalf("expected Wi-Fi for en0, got %q", got)
	}
	if got := parseServiceOrderForDevice(sample, "en5"); got != "" {
		t.Fatalf("expected disabled service en5 to be skipped, got %q", got)
	}
	if got := parseServiceOrderForDevice(sample, "bridge0"); got != "Thunderbolt Bridge" {
		t.Fatalf("expected Thunderbolt Bridge for bridge0, got %q", got)
	}
}
