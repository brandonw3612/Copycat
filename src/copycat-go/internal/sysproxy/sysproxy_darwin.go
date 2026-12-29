//go:build darwin

package sysproxy

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const networksetupBin = "/usr/sbin/networksetup"

var (
	routeInterfaceRe    = regexp.MustCompile(`(?m)^\s*interface:\s*(\S+)\s*$`)
	serviceOrderHeader  = regexp.MustCompile(`^\(\d+\)\s+(.+)$`)
	serviceOrderDevice  = regexp.MustCompile(`Device:\s*([^,\)]+)`)
)

func captureCurrentSettings() (*BackupSnapshot, error) {
	services, err := detectTargetNetworkServices()
	if err != nil {
		return nil, err
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("no active macOS network services found")
	}

	ds := &DarwinSnapshot{}
	for _, svc := range services {
		httpEP, err := getNetworksetupProxy("-getwebproxy", svc)
		if err != nil {
			return nil, fmt.Errorf("read HTTP proxy for %q: %w", svc, err)
		}
		httpsEP, err := getNetworksetupProxy("-getsecurewebproxy", svc)
		if err != nil {
			return nil, fmt.Errorf("read HTTPS proxy for %q: %w", svc, err)
		}
		ds.Services = append(ds.Services, DarwinServiceSnapshot{
			Service: svc,
			HTTP:    httpEP,
			HTTPS:   httpsEP,
		})
	}

	return &BackupSnapshot{Darwin: ds}, nil
}

func applySystemProxy(snap *BackupSnapshot, host string, port int) error {
	if snap == nil || snap.Darwin == nil || len(snap.Darwin.Services) == 0 {
		return fmt.Errorf("no target macOS network services in snapshot")
	}

	portStr := strconv.Itoa(port)
	for _, svc := range snap.Darwin.Services {
		if err := runNetworksetup("-setwebproxy", svc.Service, host, portStr); err != nil {
			return fmt.Errorf("set HTTP proxy for %q: %w", svc.Service, err)
		}
		if err := runNetworksetup("-setwebproxystate", svc.Service, "on"); err != nil {
			return fmt.Errorf("enable HTTP proxy for %q: %w", svc.Service, err)
		}
		if err := runNetworksetup("-setsecurewebproxy", svc.Service, host, portStr); err != nil {
			return fmt.Errorf("set HTTPS proxy for %q: %w", svc.Service, err)
		}
		if err := runNetworksetup("-setsecurewebproxystate", svc.Service, "on"); err != nil {
			return fmt.Errorf("enable HTTPS proxy for %q: %w", svc.Service, err)
		}
	}
	return nil
}

func restoreSystemProxy(snap *BackupSnapshot) error {
	if snap == nil || snap.Darwin == nil {
		return nil
	}

	var firstErr error
	for _, svc := range snap.Darwin.Services {
		if err := restoreDarwinEndpoint(svc.Service, "-setwebproxy", "-setwebproxystate", svc.HTTP); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := restoreDarwinEndpoint(svc.Service, "-setsecurewebproxy", "-setsecurewebproxystate", svc.HTTPS); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func restoreDarwinEndpoint(service, setCmd, stateCmd string, ep DarwinProxyEndpoint) error {
	if ep.Enabled && ep.Server != "" && ep.Port > 0 {
		if err := runNetworksetup(setCmd, service, ep.Server, strconv.Itoa(ep.Port)); err != nil {
			return err
		}
		return runNetworksetup(stateCmd, service, "on")
	}
	return runNetworksetup(stateCmd, service, "off")
}

func runNetworksetup(args ...string) error {
	out, err := exec.Command(networksetupBin, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("networksetup %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func getNetworksetupProxy(flag, service string) (DarwinProxyEndpoint, error) {
	out, err := exec.Command(networksetupBin, flag, service).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return DarwinProxyEndpoint{}, fmt.Errorf("networksetup %s %q: %s", flag, service, msg)
	}
	return parseNetworksetupProxyOutput(string(out)), nil
}

func parseNetworksetupProxyOutput(output string) DarwinProxyEndpoint {
	var ep DarwinProxyEndpoint
	for _, line := range strings.Split(output, "\n") {
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		switch key {
		case "Enabled":
			ep.Enabled = strings.EqualFold(val, "Yes")
		case "Server":
			ep.Server = val
		case "Port":
			if p, err := strconv.Atoi(val); err == nil {
				ep.Port = p
			}
		}
	}
	return ep
}

func detectTargetNetworkServices() ([]string, error) {
	// First try mapping the default route interface (e.g. en0) to its macOS network service (e.g. Wi-Fi).
	if iface := defaultRouteInterface(); iface != "" {
		if svc := findServiceForDevice(iface); svc != "" {
			return []string{svc}, nil
		}
	}

	// Fallback: list all enabled network services, preferring Wi-Fi / Ethernet.
	out, err := exec.Command(networksetupBin, "-listallnetworkservices").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("list network services: %w", err)
	}

	var preferred, fallback []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "ethernet") || strings.Contains(lower, "lan") {
			preferred = append(preferred, line)
		} else {
			fallback = append(fallback, line)
		}
	}
	if len(preferred) > 0 {
		return preferred, nil
	}
	return fallback, nil
}

func defaultRouteInterface() string {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return ""
	}
	m := routeInterfaceRe.FindStringSubmatch(string(out))
	if len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func findServiceForDevice(device string) string {
	out, err := exec.Command(networksetupBin, "-listnetworkserviceorder").CombinedOutput()
	if err != nil {
		return ""
	}
	return parseServiceOrderForDevice(string(out), device)
}

func parseServiceOrderForDevice(output, device string) string {
	var currentService string
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if m := serviceOrderHeader.FindStringSubmatch(line); len(m) == 2 {
			svc := strings.TrimSpace(m[1])
			if strings.HasPrefix(svc, "*") {
				currentService = ""
			} else {
				currentService = svc
			}
			continue
		}
		if currentService != "" {
			if m := serviceOrderDevice.FindStringSubmatch(line); len(m) == 2 {
				if strings.TrimSpace(m[1]) == device {
					return currentService
				}
			}
		}
	}
	return ""
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
