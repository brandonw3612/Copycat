package sysproxy

import (
	"path/filepath"
	"testing"
)

func TestParseUpstreamURL(t *testing.T) {
	cases := []struct {
		raw      string
		selfHost string
		selfPort int
		want     string
	}{
		{"127.0.0.1:7890", "127.0.0.1", 3612, "http://127.0.0.1:7890"},
		{"http://127.0.0.1:7890", "127.0.0.1", 3612, "http://127.0.0.1:7890"},
		{"http=127.0.0.1:7890;https=127.0.0.1:7891", "127.0.0.1", 3612, "http://127.0.0.1:7891"},
		{"127.0.0.1:3612", "127.0.0.1", 3612, ""},
		{"localhost:3612", "127.0.0.1", 3612, ""},
		{"", "127.0.0.1", 3612, ""},
	}

	for _, tc := range cases {
		got := parseUpstreamURL(tc.raw, tc.selfHost, tc.selfPort)
		gotStr := ""
		if got != nil {
			gotStr = got.String()
		}
		if gotStr != tc.want {
			t.Errorf("parseUpstreamURL(%q) = %q, want %q", tc.raw, gotStr, tc.want)
		}
	}
}

func TestBackupRoundTripAndExtractUpstream(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "proxy_backup.json")

	orig := &BackupSnapshot{
		Version:   1,
		Platform:  "windows",
		PID:       999999,
		ProxyAddr: "127.0.0.1:3612",
		Windows: &WindowsSnapshot{
			HasProxyEnable: true,
			ProxyEnable:    1,
			HasProxyServer: true,
			ProxyServer:    "127.0.0.1:7890",
		},
	}

	if err := writeBackupAtomic(backupPath, orig); err != nil {
		t.Fatalf("writeBackupAtomic: %v", err)
	}

	loaded, err := readBackup(backupPath)
	if err != nil {
		t.Fatalf("readBackup: %v", err)
	}

	upstream := extractUpstreamProxy(loaded, "127.0.0.1", 3612)
	if upstream == nil || upstream.String() != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected upstream: %v", upstream)
	}
}
