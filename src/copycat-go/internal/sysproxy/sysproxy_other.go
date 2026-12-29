//go:build !windows && !darwin

package sysproxy

import "syscall"

func captureCurrentSettings() (*BackupSnapshot, error) {
	return nil, ErrUnsupportedPlatform
}

func applySystemProxy(_ *BackupSnapshot, _ string, _ int) error {
	return ErrUnsupportedPlatform
}

func restoreSystemProxy(_ *BackupSnapshot) error {
	return ErrUnsupportedPlatform
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
