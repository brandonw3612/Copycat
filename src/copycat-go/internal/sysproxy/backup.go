package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrUnsupportedPlatform is returned when system proxy configuration is not supported on the current OS.
var ErrUnsupportedPlatform = errors.New("automatic system proxy configuration is not supported on this operating system")

// BackupSnapshot persists the user's original system proxy settings so crashes never strand the system offline.
type BackupSnapshot struct {
	Version   int              `json:"version"`
	Platform  string           `json:"platform"`
	PID       int              `json:"pid"`
	ProxyAddr string           `json:"proxyAddr"`
	CreatedAt time.Time        `json:"createdAt"`
	Windows   *WindowsSnapshot `json:"windows,omitempty"`
	Darwin    *DarwinSnapshot  `json:"darwin,omitempty"`
}

// WindowsSnapshot captures HKCU Internet Settings proxy registry values.
type WindowsSnapshot struct {
	HasProxyEnable   bool   `json:"hasProxyEnable"`
	ProxyEnable      uint32 `json:"proxyEnable"`
	HasProxyServer   bool   `json:"hasProxyServer"`
	ProxyServer      string `json:"proxyServer,omitempty"`
	HasProxyOverride bool   `json:"hasProxyOverride"`
	ProxyOverride    string `json:"proxyOverride,omitempty"`
	HasAutoConfigURL bool   `json:"hasAutoConfigURL"`
	AutoConfigURL    string `json:"autoConfigURL,omitempty"`
}

// DarwinProxyEndpoint captures one macOS HTTP or HTTPS proxy setting.
type DarwinProxyEndpoint struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// DarwinServiceSnapshot captures proxy settings for one macOS network service.
type DarwinServiceSnapshot struct {
	Service string              `json:"service"`
	HTTP    DarwinProxyEndpoint `json:"http"`
	HTTPS   DarwinProxyEndpoint `json:"https"`
}

// DarwinSnapshot captures all modified macOS network services.
type DarwinSnapshot struct {
	Services []DarwinServiceSnapshot `json:"services"`
}

// Manager manages applying and safely restoring system proxy configuration.
type Manager struct {
	backupPath string

	mu      sync.Mutex
	active  bool
	applied *BackupSnapshot
}

// NewManager creates a system proxy manager storing crash-recovery snapshots at backupPath.
func NewManager(backupPath string) *Manager {
	return &Manager{
		backupPath: backupPath,
	}
}

// Enable saves the current system proxy state (preserving any unrecovered crash backup),
// points the OS HTTP/HTTPS proxy to host:port, and returns any pre-existing upstream proxy URL
// suitable for proxy chaining (nil if none or if it points back to host:port).
func (m *Manager) Enable(host string, port int) (*url.URL, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))

	// Check whether an unrecovered backup from a crashed process already exists.
	var snap *BackupSnapshot
	if existing, err := readBackup(m.backupPath); err == nil && existing != nil {
		if existing.PID != os.Getpid() && !processExists(existing.PID) {
			// Preserve the true original settings from before the previous crash,
			// updating only PID and ProxyAddr for this session.
			existing.PID = os.Getpid()
			existing.ProxyAddr = targetAddr
			snap = existing
		}
	}

	if snap == nil {
		captured, err := captureCurrentSettings()
		if err != nil {
			return nil, err
		}
		captured.Version = 1
		captured.Platform = runtime.GOOS
		captured.PID = os.Getpid()
		captured.ProxyAddr = targetAddr
		captured.CreatedAt = time.Now().UTC()
		snap = captured
	}

	if err := writeBackupAtomic(m.backupPath, snap); err != nil {
		return nil, fmt.Errorf("write system proxy backup: %w", err)
	}

	if err := applySystemProxy(snap, host, port); err != nil {
		return nil, err
	}

	m.active = true
	m.applied = snap

	upstream := extractUpstreamProxy(snap, host, port)
	return upstream, nil
}

// Restore restores the original system proxy settings recorded during Enable.
// Safe to call multiple times or when Enable was never called.
func (m *Manager) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active && m.applied == nil {
		return nil
	}

	snap := m.applied
	if snap == nil {
		loaded, err := readBackup(m.backupPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				m.active = false
				return nil
			}
			return err
		}
		snap = loaded
	}

	if err := restoreSystemProxy(snap); err != nil {
		return err
	}

	_ = os.Remove(m.backupPath)
	m.active = false
	m.applied = nil
	return nil
}

// IsActive reports whether this manager currently has a system proxy applied.
func (m *Manager) IsActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// RestoreFromBackup restores system proxy settings from a persisted backup file, if present.
// Returns restored=false, err=nil if no backup file exists.
func RestoreFromBackup(backupPath string) (bool, error) {
	snap, err := readBackup(backupPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if snap == nil {
		return false, nil
	}
	if err := restoreSystemProxy(snap); err != nil {
		return false, err
	}
	_ = os.Remove(backupPath)
	return true, nil
}

func readBackup(path string) (*BackupSnapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap BackupSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("parse proxy backup %s: %w", path, err)
	}
	return &snap, nil
}

func writeBackupAtomic(path string, snap *BackupSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// parseUpstreamURL normalizes a proxy server string into an http:// URL and avoids loops back to selfHost:selfPort.
func parseUpstreamURL(raw, selfHost string, selfPort int) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	// Windows ProxyServer can be semicolon-delimited like "http=127.0.0.1:7890;https=127.0.0.1:7890".
	if strings.Contains(raw, "=") {
		candidates := map[string]string{}
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 {
				candidates[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
			}
		}
		if v := candidates["https"]; v != "" {
			raw = v
		} else if v := candidates["http"]; v != "" {
			raw = v
		} else {
			return nil
		}
	}

	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}

	if isSameLoopbackEndpoint(u.Host, selfHost, selfPort) {
		return nil
	}
	return u
}

func isSameLoopbackEndpoint(addr, selfHost string, selfPort int) bool {
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p != selfPort {
		return false
	}
	h = strings.ToLower(strings.TrimSpace(h))
	selfHost = strings.ToLower(strings.TrimSpace(selfHost))
	if h == selfHost {
		return true
	}
	isLoopback := func(s string) bool {
		return s == "127.0.0.1" || s == "localhost" || s == "::1"
	}
	return isLoopback(h) && isLoopback(selfHost)
}

func extractUpstreamProxy(snap *BackupSnapshot, selfHost string, selfPort int) *url.URL {
	if snap == nil {
		return nil
	}
	if snap.Windows != nil && snap.Windows.HasProxyEnable && snap.Windows.ProxyEnable != 0 {
		return parseUpstreamURL(snap.Windows.ProxyServer, selfHost, selfPort)
	}
	if snap.Darwin != nil {
		for _, svc := range snap.Darwin.Services {
			if svc.HTTPS.Enabled && svc.HTTPS.Server != "" && svc.HTTPS.Port > 0 {
				raw := net.JoinHostPort(svc.HTTPS.Server, strconv.Itoa(svc.HTTPS.Port))
				if u := parseUpstreamURL(raw, selfHost, selfPort); u != nil {
					return u
				}
			}
			if svc.HTTP.Enabled && svc.HTTP.Server != "" && svc.HTTP.Port > 0 {
				raw := net.JoinHostPort(svc.HTTP.Server, strconv.Itoa(svc.HTTP.Port))
				if u := parseUpstreamURL(raw, selfHost, selfPort); u != nil {
					return u
				}
			}
		}
	}
	return nil
}
