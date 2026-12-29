//go:build windows

package sysproxy

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKeyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39

	defaultWindowsProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

var (
	modWininet            = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = modWininet.NewProc("InternetSetOptionW")
)

func captureCurrentSettings() (*BackupSnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer k.Close()

	ws := &WindowsSnapshot{}

	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		ws.HasProxyEnable = true
		ws.ProxyEnable = uint32(v)
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("read ProxyEnable: %w", err)
	}

	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		ws.HasProxyServer = true
		ws.ProxyServer = v
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("read ProxyServer: %w", err)
	}

	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		ws.HasProxyOverride = true
		ws.ProxyOverride = v
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("read ProxyOverride: %w", err)
	}

	if v, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		ws.HasAutoConfigURL = true
		ws.AutoConfigURL = v
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("read AutoConfigURL: %w", err)
	}

	return &BackupSnapshot{Windows: ws}, nil
}

func applySystemProxy(snap *BackupSnapshot, host string, port int) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings registry key for write: %w", err)
	}
	defer k.Close()

	proxyAddr := net.JoinHostPort(host, strconv.Itoa(port))
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}

	override := defaultWindowsProxyOverride
	if snap != nil && snap.Windows != nil && snap.Windows.HasProxyOverride && snap.Windows.ProxyOverride != "" {
		override = snap.Windows.ProxyOverride
	}
	if err := k.SetStringValue("ProxyOverride", override); err != nil {
		return fmt.Errorf("set ProxyOverride: %w", err)
	}

	// Temporarily clear PAC AutoConfigURL so WinINet honors ProxyServer immediately.
	if snap != nil && snap.Windows != nil && snap.Windows.HasAutoConfigURL {
		_ = k.DeleteValue("AutoConfigURL")
	}

	notifyInternetSettingsChanged()
	return nil
}

func restoreSystemProxy(snap *BackupSnapshot) error {
	if snap == nil || snap.Windows == nil {
		return nil
	}
	ws := snap.Windows

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings registry key for restore: %w", err)
	}
	defer k.Close()

	if ws.HasProxyEnable {
		if err := k.SetDWordValue("ProxyEnable", ws.ProxyEnable); err != nil {
			return fmt.Errorf("restore ProxyEnable: %w", err)
		}
	} else {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}

	if ws.HasProxyServer {
		if err := k.SetStringValue("ProxyServer", ws.ProxyServer); err != nil {
			return fmt.Errorf("restore ProxyServer: %w", err)
		}
	} else {
		_ = k.DeleteValue("ProxyServer")
	}

	if ws.HasProxyOverride {
		if err := k.SetStringValue("ProxyOverride", ws.ProxyOverride); err != nil {
			return fmt.Errorf("restore ProxyOverride: %w", err)
		}
	} else {
		_ = k.DeleteValue("ProxyOverride")
	}

	if ws.HasAutoConfigURL {
		if err := k.SetStringValue("AutoConfigURL", ws.AutoConfigURL); err != nil {
			return fmt.Errorf("restore AutoConfigURL: %w", err)
		}
	} else {
		_ = k.DeleteValue("AutoConfigURL")
	}

	notifyInternetSettingsChanged()
	return nil
}

func notifyInternetSettingsChanged() {
	_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionRefresh), 0, 0)
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return false
	}
	const stillActive = 259
	return exitCode == stillActive
}
