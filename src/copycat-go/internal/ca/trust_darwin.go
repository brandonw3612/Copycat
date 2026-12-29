//go:build darwin

package ca

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// IsTrusted checks whether the certificate at certPath is trusted by macOS trust evaluation.
func IsTrusted(certPath string) (bool, error) {
	der, _, err := LoadDER(certPath)
	if err != nil {
		return false, err
	}

	// Primary check: ask macOS security tool whether this certificate verifies as trusted.
	cmd := exec.Command("/usr/bin/security", "verify-cert", "-c", certPath)
	if err := cmd.Run(); err == nil {
		return true, nil
	}

	// Secondary check: verify presence in user trust settings dump (handles self-signed CAs
	// that are explicitly marked trustRoot in user trust settings).
	sha1Hex := strings.ToUpper(hex.EncodeToString(sha1Sum(der)))
	out, err := exec.Command("/usr/bin/security", "dump-trust-settings").CombinedOutput()
	if err == nil && strings.Contains(strings.ToUpper(string(out)), sha1Hex) {
		return true, nil
	}

	return false, nil
}

// Trust adds the CA certificate to the current user's login keychain as a trusted root.
// Returns alreadyTrusted=true without triggering a Keychain prompt if already trusted.
func Trust(certPath string) (bool, error) {
	if _, err := os.Stat(certPath); err != nil {
		return false, fmt.Errorf("certificate not found at %s: %w", certPath, err)
	}

	if trusted, err := IsTrusted(certPath); err == nil && trusted {
		return true, nil
	}

	args := []string{"add-trusted-cert", "-r", "trustRoot"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		loginKeychain := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
		if _, statErr := os.Stat(loginKeychain); statErr == nil {
			args = append(args, "-k", loginKeychain)
		}
	}
	args = append(args, certPath)

	cmd := exec.Command("/usr/bin/security", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(output))
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Errorf("failed to trust root certificate: %s", msg)
	}

	return false, nil
}

func sha1Sum(b []byte) []byte {
	s := sha1.Sum(b)
	return s[:]
}
