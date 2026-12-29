package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/projectcirrus/copycat/internal/ca"
	"github.com/projectcirrus/copycat/internal/paths"
	"github.com/projectcirrus/copycat/internal/protocol"
	"github.com/projectcirrus/copycat/internal/proxy"
	"github.com/projectcirrus/copycat/internal/sysproxy"
	"github.com/projectcirrus/copycat/internal/uriopen"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdin, stdout, stderr)
	case "handoff":
		return runHandoff(args[1:], stdout, stderr)
	case "trust-ca":
		return runTrustCA(args[1:], stdout, stderr)
	case "restore-proxy":
		return runRestoreProxy(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "copycat %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Copycat - Cross-platform MITM proxy sidecar & credential handoff CLI

Usage:
  copycat <command> [flags]

Commands:
  serve          Run as a sidecar proxy speaking NDJSON on stdin/stdout
  handoff        Run interactively, capture once, restore proxy, and open callback URI
  trust-ca       Ensure the Copycat CA exists and install/check OS trust
  restore-proxy  Restore system proxy settings from a saved backup snapshot
  version        Print version information

Run "copycat <command> -h" for command-specific flags.
`)
}

func runServe(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	host := fs.String("host", "127.0.0.1", "bind host for the proxy server")
	port := fs.Int("port", 3612, "preferred proxy port (0 for random available port)")
	certDirFlag := fs.String("cert-dir", "", "directory for CA certificate, key, and state files")
	autoTrust := fs.Bool("auto-trust", false, "automatically trust the Copycat root CA in the OS store")
	enableSysProxy := fs.Bool("system-proxy", false, "automatically configure and restore OS system proxy")
	chainUpstream := fs.Bool("chain-upstream", true, "chain to any pre-existing system proxy when --system-proxy is enabled")
	mitmDomainsFlag := fs.String("mitm-domains", strings.Join(proxy.DefaultMitmDomains, ","), "comma-separated host/wildcard patterns to MITM")
	mitmAll := fs.Bool("mitm-all", false, "MITM all HTTPS hosts instead of filtering by --mitm-domains")
	allowAnonymous := fs.Bool("allow-anonymous", false, "emit /eapi/ captures even when MUSIC_U is absent")
	noStdinWatch := fs.Bool("no-stdin-watch", false, "do not exit when stdin reaches EOF")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	writer := protocol.NewWriter(stdout)
	dataDir := paths.ResolveDataDir(*certDirFlag)

	material, err := ca.Ensure(dataDir)
	if err != nil {
		_ = writer.EmitError("", "ca_setup_failed", err.Error())
		return 1
	}

	trusted := false
	if *autoTrust {
		if _, trustErr := ca.Trust(material.CertPath); trustErr != nil {
			_ = writer.EmitError("", "trust_failed", trustErr.Error())
		} else {
			trusted = true
		}
	} else if t, checkErr := ca.IsTrusted(material.CertPath); checkErr == nil {
		trusted = t
	}

	matcher := proxy.NewDomainMatcher(proxy.ParseDomainList(*mitmDomainsFlag), *mitmAll)

	srv := proxy.NewServer(proxy.Config{
		Host:          *host,
		PreferredPort: *port,
		TLSCert:       material.TLSCert,
		Domains:       matcher,
		RequireAuth:   !*allowAnonymous,
		OnCaptured: func(_ proxy.CapturedHeaders, rawJSON []byte) {
			_ = writer.Emit(protocol.Event{
				Type: protocol.EventHeaders,
				Data: json.RawMessage(rawJSON),
			})
		},
		OnServerError: func(srvErr error) {
			_ = writer.EmitError("", "proxy_server_error", srvErr.Error())
		},
	})

	actualPort, err := srv.Start()
	if err != nil {
		_ = writer.EmitError("", "proxy_start_failed", err.Error())
		return 1
	}

	sysProxyMgr := sysproxy.NewManager(paths.ProxyBackupPath(dataDir))

	var cleanupOnce sync.Once
	cleanup := func(reason string) {
		cleanupOnce.Do(func() {
			if restoreErr := sysProxyMgr.Restore(); restoreErr != nil {
				_ = writer.EmitError("", "system_proxy_restore_failed", restoreErr.Error())
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
			_ = writer.Emit(protocol.Event{
				Type:   protocol.EventStopped,
				Reason: reason,
			})
		})
	}
	defer cleanup("exit")

	sysProxyActive := false
	if *enableSysProxy {
		upstream, spErr := sysProxyMgr.Enable(*host, actualPort)
		if spErr != nil {
			_ = writer.EmitError("", "system_proxy_failed", spErr.Error())
		} else {
			sysProxyActive = true
			if *chainUpstream && upstream != nil {
				srv.SetUpstreamProxy(upstream)
			}
		}
	}

	if err := writer.Emit(protocol.Event{
		Type:        protocol.EventReady,
		Host:        *host,
		Port:        actualPort,
		CertPath:    material.CertPath,
		CertTrusted: protocol.BoolPtr(trusted),
		SystemProxy: protocol.BoolPtr(sysProxyActive),
	}); err != nil {
		return 1
	}

	stopCh := make(chan string, 2)
	signalStop := func(reason string) {
		select {
		case stopCh <- reason:
		default:
		}
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		sig := <-sigCh
		signalStop("signal:" + sig.String())
	}()

	if !*noStdinWatch && stdin != nil {
		go func() {
			_ = protocol.ReadCommands(stdin, func(cmd protocol.Command) {
				switch strings.ToLower(strings.TrimSpace(cmd.Cmd)) {
				case protocol.CmdStop:
					signalStop("command")
				case protocol.CmdReset:
					srv.ResetDedupe()
				case protocol.CmdTrustCA:
					already, trustErr := ca.Trust(material.CertPath)
					if trustErr != nil {
						_ = writer.EmitError(cmd.ID, "trust_failed", trustErr.Error())
					} else {
						_ = writer.Emit(protocol.Event{
							Type:           protocol.EventTrustResult,
							ID:             cmd.ID,
							CertPath:       material.CertPath,
							CertTrusted:    protocol.BoolPtr(true),
							AlreadyTrusted: protocol.BoolPtr(already),
						})
					}
				case protocol.CmdEnableSystemProxy:
					upstream, spErr := sysProxyMgr.Enable(*host, actualPort)
					if spErr != nil {
						_ = writer.EmitError(cmd.ID, "system_proxy_failed", spErr.Error())
					} else {
						if *chainUpstream && upstream != nil {
							srv.SetUpstreamProxy(upstream)
						}
						_ = writer.Emit(protocol.Event{
							Type:        protocol.EventSystemProxyResult,
							ID:          cmd.ID,
							SystemProxy: protocol.BoolPtr(true),
						})
					}
				case protocol.CmdDisableSystemProxy:
					if spErr := sysProxyMgr.Restore(); spErr != nil {
						_ = writer.EmitError(cmd.ID, "system_proxy_restore_failed", spErr.Error())
					} else {
						srv.SetUpstreamProxy(nil)
						_ = writer.Emit(protocol.Event{
							Type:        protocol.EventSystemProxyResult,
							ID:          cmd.ID,
							SystemProxy: protocol.BoolPtr(false),
						})
					}
				default:
					_ = writer.EmitError(cmd.ID, "unknown_command", fmt.Sprintf("unknown command %q", cmd.Cmd))
				}
			}, func(_ string, parseErr error) {
				_ = writer.EmitError("", "invalid_command", parseErr.Error())
			})
			signalStop("stdin_eof")
		}()
	}

	reason := <-stopCh
	cleanup(reason)
	return 0
}

func runHandoff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handoff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	callbackURI := fs.String("uri", "", "custom app callback URI (required), e.g. cirrus://copycat")
	pairingCode := fs.String("code", "", "optional one-time pairing code used to HMAC-SHA256 sign the handoff payload")
	encoding := fs.String("encoding", uriopen.EncodingBase64URL, "payload encoding: base64url or gzip-base64url")
	host := fs.String("host", "127.0.0.1", "bind host for the proxy server")
	port := fs.Int("port", 3612, "preferred proxy port (0 for random available port)")
	certDirFlag := fs.String("cert-dir", "", "directory for CA certificate, key, and state files")
	autoTrust := fs.Bool("auto-trust", true, "automatically trust the Copycat root CA in the OS store")
	enableSysProxy := fs.Bool("system-proxy", true, "automatically configure and restore OS system proxy")
	chainUpstream := fs.Bool("chain-upstream", true, "chain to any pre-existing system proxy when --system-proxy is enabled")
	mitmDomainsFlag := fs.String("mitm-domains", strings.Join(proxy.DefaultMitmDomains, ","), "comma-separated host/wildcard patterns to MITM")
	mitmAll := fs.Bool("mitm-all", false, "MITM all HTTPS hosts instead of filtering by --mitm-domains")
	allowAnonymous := fs.Bool("allow-anonymous", false, "allow handoff even when MUSIC_U is absent")
	timeout := fs.Duration("timeout", 5*time.Minute, "maximum time to wait for credential capture (0 disables timeout)")
	dryRun := fs.Bool("dry-run", false, "print the constructed handoff URI to stdout without opening it")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if _, err := uriopen.ValidateScheme(*callbackURI); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	if strings.Contains(*callbackURI, "{sig}") && strings.TrimSpace(*pairingCode) == "" {
		fmt.Fprintf(stderr, "Error: callback URI contains {sig} placeholder but --code was not provided\n")
		return 2
	}
	if _, err := uriopen.EncodePayload([]byte("{}"), *encoding); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	dataDir := paths.ResolveDataDir(*certDirFlag)
	material, err := ca.Ensure(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "Error setting up CA certificate: %v\n", err)
		return 1
	}

	if *autoTrust {
		already, trustErr := ca.Trust(material.CertPath)
		if trustErr != nil {
			fmt.Fprintf(stderr, "Warning: failed to automatically trust CA certificate: %v\n", trustErr)
			fmt.Fprintf(stderr, "         Please manually trust: %s\n", material.CertPath)
		} else if already {
			fmt.Fprintf(stderr, "[1/3] Root CA already trusted (%s)\n", material.CertPath)
		} else {
			fmt.Fprintf(stderr, "[1/3] Root CA trusted (%s)\n", material.CertPath)
		}
	}

	capturedCh := make(chan []byte, 1)
	matcher := proxy.NewDomainMatcher(proxy.ParseDomainList(*mitmDomainsFlag), *mitmAll)

	srv := proxy.NewServer(proxy.Config{
		Host:          *host,
		PreferredPort: *port,
		TLSCert:       material.TLSCert,
		Domains:       matcher,
		RequireAuth:   !*allowAnonymous,
		OnCaptured: func(_ proxy.CapturedHeaders, rawJSON []byte) {
			copied := append([]byte(nil), rawJSON...)
			select {
			case capturedCh <- copied:
			default:
			}
		},
		OnServerError: func(srvErr error) {
			fmt.Fprintf(stderr, "Proxy server error: %v\n", srvErr)
		},
	})

	actualPort, err := srv.Start()
	if err != nil {
		fmt.Fprintf(stderr, "Error starting proxy server: %v\n", err)
		return 1
	}

	sysProxyMgr := sysproxy.NewManager(paths.ProxyBackupPath(dataDir))

	var restoreOnce sync.Once
	restoreAll := func() {
		restoreOnce.Do(func() {
			if restoreErr := sysProxyMgr.Restore(); restoreErr != nil {
				fmt.Fprintf(stderr, "Warning: failed to restore system proxy: %v\n", restoreErr)
				fmt.Fprintf(stderr, "         Run `copycat restore-proxy` to retry.\n")
			} else if *enableSysProxy {
				fmt.Fprintf(stderr, "[*] System proxy restored.\n")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		})
	}
	defer restoreAll()

	if *enableSysProxy {
		upstream, spErr := sysProxyMgr.Enable(*host, actualPort)
		if spErr != nil {
			fmt.Fprintf(stderr, "Warning: failed to enable system proxy automatically: %v\n", spErr)
			fmt.Fprintf(stderr, "         Please configure your proxy manually to %s:%d\n", *host, actualPort)
		} else {
			if *chainUpstream && upstream != nil {
				srv.SetUpstreamProxy(upstream)
				fmt.Fprintf(stderr, "[2/3] System proxy enabled -> %s:%d (chaining upstream %s)\n", *host, actualPort, upstream.Host)
			} else {
				fmt.Fprintf(stderr, "[2/3] System proxy enabled -> %s:%d\n", *host, actualPort)
			}
		}
	} else {
		fmt.Fprintf(stderr, "[2/3] Proxy listening on %s:%d\n", *host, actualPort)
	}

	fmt.Fprintf(stderr, "[3/3] Waiting for NetEase Cloud Music request (Press Ctrl+C to cancel)...\n")

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var timeoutCh <-chan time.Time
	if *timeout > 0 {
		timer := time.NewTimer(*timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	var payloadJSON []byte
	select {
	case payloadJSON = <-capturedCh:
		fmt.Fprintf(stderr, "[+] Credentials captured!\n")
	case <-sigCh:
		fmt.Fprintf(stderr, "\n[*] Cancelled by user.\n")
		restoreAll()
		return 130
	case <-timeoutCh:
		fmt.Fprintf(stderr, "\n[-] Timed out after %s without capturing credentials.\n", *timeout)
		restoreAll()
		return 1
	}

	// Restore system proxy BEFORE launching the target app URI.
	restoreAll()

	finalURI, err := uriopen.BuildHandoffURI(*callbackURI, payloadJSON, *encoding, *pairingCode)
	if err != nil {
		fmt.Fprintf(stderr, "Error building handoff URI: %v\n", err)
		return 1
	}

	if *dryRun {
		fmt.Fprintln(stdout, finalURI)
		return 0
	}

	fmt.Fprintf(stderr, "[*] Handing off credentials to app...\n")
	if err := uriopen.Open(finalURI); err != nil {
		fmt.Fprintf(stderr, "Error opening callback URI: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "[+] Handoff complete. You may close this window.\n")
	return 0
}

func runTrustCA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trust-ca", flag.ContinueOnError)
	fs.SetOutput(stderr)

	certDirFlag := fs.String("cert-dir", "", "directory for CA certificate and key")
	checkOnly := fs.Bool("check-only", false, "only check trust status without modifying OS trust store")
	jsonOut := fs.Bool("json", false, "output result as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	dataDir := paths.ResolveDataDir(*certDirFlag)
	material, err := ca.Ensure(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}

	if *checkOnly {
		trusted, checkErr := ca.IsTrusted(material.CertPath)
		if checkErr != nil {
			fmt.Fprintf(stderr, "Error: %v\n", checkErr)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"certPath": material.CertPath,
				"trusted":  trusted,
			})
		} else {
			fmt.Fprintf(stdout, "certPath=%s trusted=%v\n", material.CertPath, trusted)
		}
		return 0
	}

	already, err := ca.Trust(material.CertPath)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"certPath":       material.CertPath,
			"trusted":        true,
			"alreadyTrusted": already,
		})
	} else if already {
		fmt.Fprintf(stdout, "CA certificate is already trusted: %s\n", material.CertPath)
	} else {
		fmt.Fprintf(stdout, "CA certificate trusted: %s\n", material.CertPath)
	}
	return 0
}

func runRestoreProxy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	certDirFlag := fs.String("cert-dir", "", "directory containing proxy_backup.json")
	jsonOut := fs.Bool("json", false, "output result as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	dataDir := paths.ResolveDataDir(*certDirFlag)
	backupPath := paths.ProxyBackupPath(dataDir)
	restored, err := sysproxy.RestoreFromBackup(backupPath)
	if err != nil {
		fmt.Fprintf(stderr, "Error restoring system proxy: %v\n", err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"backupPath": backupPath,
			"restored":   restored,
		})
	} else if restored {
		fmt.Fprintf(stdout, "System proxy restored from %s\n", backupPath)
	} else {
		fmt.Fprintf(stdout, "No saved system proxy backup found at %s\n", backupPath)
	}
	return 0
}
