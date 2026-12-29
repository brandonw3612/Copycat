//go:build darwin

package uriopen

import (
	"fmt"
	"os/exec"
	"strings"
)

// Open launches uri via macOS /usr/bin/open.
func Open(uri string) error {
	if _, err := ValidateScheme(uri); err != nil {
		return err
	}

	out, err := exec.Command("/usr/bin/open", uri).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("open URI failed: %s", msg)
	}
	return nil
}
