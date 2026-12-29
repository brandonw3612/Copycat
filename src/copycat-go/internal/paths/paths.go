package paths

import (
	"os"
	"path/filepath"
	"runtime"
)

const (
	OrgDirName       = "ProjectCirrus"
	AppDirName       = "Copycat"
	CertFileName     = "copycat_ca.crt"
	KeyFileName      = "copycat_ca.key"
	ProxyBackupFile  = "proxy_backup.json"
)

// DefaultDataDir returns the platform-standard Copycat data directory,
// matching the existing .NET and Swift SDK conventions:
//   - Windows: %LOCALAPPDATA%\ProjectCirrus\Copycat
//   - macOS:   ~/Library/Application Support/ProjectCirrus/Copycat
//   - Linux:   $XDG_DATA_HOME/ProjectCirrus/Copycat or ~/.local/share/ProjectCirrus/Copycat
func DefaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			return filepath.Join(localAppData, OrgDirName, AppDirName)
		}
		if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
			return filepath.Join(cacheDir, OrgDirName, AppDirName)
		}
	case "darwin":
		if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
			return filepath.Join(configDir, OrgDirName, AppDirName)
		}
	default:
		if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
			return filepath.Join(xdgData, OrgDirName, AppDirName)
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "share", OrgDirName, AppDirName)
		}
	}

	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, OrgDirName, AppDirName)
	}
	return filepath.Join(os.TempDir(), OrgDirName, AppDirName)
}

// ResolveDataDir returns override if non-empty, otherwise DefaultDataDir().
func ResolveDataDir(override string) string {
	if override != "" {
		return override
	}
	return DefaultDataDir()
}

// CertPath returns the CA certificate path inside dir.
func CertPath(dir string) string {
	return filepath.Join(dir, CertFileName)
}

// KeyPath returns the CA private key path inside dir.
func KeyPath(dir string) string {
	return filepath.Join(dir, KeyFileName)
}

// ProxyBackupPath returns the system proxy backup snapshot path inside dir.
func ProxyBackupPath(dir string) string {
	return filepath.Join(dir, ProxyBackupFile)
}
