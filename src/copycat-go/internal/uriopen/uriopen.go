package uriopen

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const (
	EncodingBase64URL     = "base64url"
	EncodingGzipBase64URL = "gzip-base64url"
)

var forbiddenSchemes = map[string]struct{}{
	"http":       {},
	"https":      {},
	"file":       {},
	"javascript": {},
	"vbscript":   {},
	"data":       {},
	"ms-msdt":    {},
	"search-ms":  {},
	"cmd":        {},
	"shell":      {},
}

// ValidateScheme checks that rawURI uses a safe custom application URI scheme.
func ValidateScheme(rawURI string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return nil, fmt.Errorf("callback URI is required")
	}

	// Replace placeholders temporarily so url.Parse accepts template URIs cleanly.
	parseTarget := strings.NewReplacer(
		"{payload}", "placeholder",
		"{sig}", "placeholder",
	).Replace(trimmed)
	parsed, err := url.Parse(parseTarget)
	if err != nil {
		return nil, fmt.Errorf("invalid callback URI %q: %w", rawURI, err)
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme == "" {
		return nil, fmt.Errorf("callback URI %q is missing a scheme", rawURI)
	}
	if _, blocked := forbiddenSchemes[scheme]; blocked {
		return nil, fmt.Errorf("callback URI scheme %q is not allowed; expected a custom app scheme", scheme)
	}
	return parsed, nil
}

// EncodePayload encodes JSON bytes using the requested URI-safe encoding.
func EncodePayload(payloadJSON []byte, encoding string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", EncodingBase64URL:
		return base64.RawURLEncoding.EncodeToString(payloadJSON), nil
	case EncodingGzipBase64URL:
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(payloadJSON); err != nil {
			_ = gz.Close()
			return "", fmt.Errorf("gzip compress payload: %w", err)
		}
		if err := gz.Close(); err != nil {
			return "", fmt.Errorf("gzip finish payload: %w", err)
		}
		return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
	default:
		return "", fmt.Errorf("unsupported payload encoding %q (expected %q or %q)", encoding, EncodingBase64URL, EncodingGzipBase64URL)
	}
}

// SignPayload computes a base64url-encoded (unpadded) HMAC-SHA256 signature of encodedPayload
// keyed by pairingCode.
func SignPayload(encodedPayload, pairingCode string) string {
	mac := hmac.New(sha256.New, []byte(pairingCode))
	_, _ = mac.Write([]byte(encodedPayload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyPayloadSignature checks a base64url-encoded HMAC-SHA256 signature in constant time.
func VerifyPayloadSignature(encodedPayload, pairingCode, signature string) bool {
	if pairingCode == "" || signature == "" {
		return false
	}
	actual, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(pairingCode))
	_, _ = mac.Write([]byte(encodedPayload))
	expected := mac.Sum(nil)
	return hmac.Equal(actual, expected)
}

// BuildHandoffURI constructs the final app-activation URI from rawTemplate and captured JSON payload.
// If pairingCode is non-empty, an HMAC-SHA256 signature of the encoded payload is attached via the
// "sig" query parameter (or "{sig}" placeholder), without exposing pairingCode in the URI.
// If rawTemplate contains "{payload}", it is replaced verbatim; otherwise v=1, encoding, payload,
// and optional sig query parameters are appended while preserving any existing query parameters.
func BuildHandoffURI(rawTemplate string, payloadJSON []byte, encoding, pairingCode string) (string, error) {
	if encoding == "" {
		encoding = EncodingBase64URL
	}
	pairingCode = strings.TrimSpace(pairingCode)
	if strings.Contains(rawTemplate, "{sig}") && pairingCode == "" {
		return "", fmt.Errorf("callback URI contains {sig} placeholder but --code was not provided")
	}
	if _, err := ValidateScheme(rawTemplate); err != nil {
		return "", err
	}

	encoded, err := EncodePayload(payloadJSON, encoding)
	if err != nil {
		return "", err
	}

	var sig string
	if pairingCode != "" {
		sig = SignPayload(encoded, pairingCode)
	}

	if strings.Contains(rawTemplate, "{payload}") || strings.Contains(rawTemplate, "{sig}") {
		out := strings.ReplaceAll(rawTemplate, "{payload}", encoded)
		if strings.Contains(out, "{sig}") {
			out = strings.ReplaceAll(out, "{sig}", sig)
			return out, nil
		}
		if sig != "" {
			u, err := url.Parse(strings.TrimSpace(out))
			if err != nil {
				return "", fmt.Errorf("parse callback URI: %w", err)
			}
			q := u.Query()
			q.Set("sig", sig)
			u.RawQuery = q.Encode()
			return u.String(), nil
		}
		return out, nil
	}

	u, err := url.Parse(strings.TrimSpace(rawTemplate))
	if err != nil {
		return "", fmt.Errorf("parse callback URI: %w", err)
	}
	q := u.Query()
	q.Set("v", "1")
	q.Set("encoding", encoding)
	q.Set("payload", encoded)
	if sig != "" {
		q.Set("sig", sig)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
