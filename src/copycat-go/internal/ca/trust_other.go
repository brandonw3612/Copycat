//go:build !windows && !darwin

package ca

// IsTrusted is not supported on this platform.
func IsTrusted(certPath string) (bool, error) {
	return false, ErrUnsupportedPlatform
}

// Trust is not supported on this platform.
func Trust(certPath string) (bool, error) {
	return false, ErrUnsupportedPlatform
}
