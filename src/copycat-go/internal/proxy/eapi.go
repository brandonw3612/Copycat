package proxy

import (
	"crypto/aes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	eapiAESKey   = "e82ckenh8dichen8"
	eapiSplitTag = "-36cd479b6b5-"
)

// CapturedHeaders preserves Copycat's wire/SDK schema consumed by Cirrus:
//   - EApiHeaders: static decrypted EAPI header object (Cirrus EapiHandler.cs)
//   - Cookies:     HTTP cookies + backfilled auth cookies (Cirrus MusicApi.cs)
//   - Headers:     only User-Agent (Cirrus MusicApi.cs)
type CapturedHeaders struct {
	EApiHeaders map[string]any    `json:"EApiHeaders,omitempty"`
	Cookies     map[string]string `json:"Cookies,omitempty"`
	Headers     map[string]string `json:"Headers,omitempty"`
}

// IsEmpty reports whether no fields were extracted.
func (c CapturedHeaders) IsEmpty() bool {
	return len(c.EApiHeaders) == 0 && len(c.Cookies) == 0 && len(c.Headers) == 0
}

// HasAuthCredential reports whether a non-empty MUSIC_U login credential is present.
func (c CapturedHeaders) HasAuthCredential() bool {
	if strings.TrimSpace(c.Cookies["MUSIC_U"]) != "" {
		return true
	}
	if v, ok := c.EApiHeaders["MUSIC_U"]; ok {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

// ExtractEapiCapture parses an intercepted /eapi/ POST request body and HTTP headers
// into the purified CapturedHeaders shape consumed by Cirrus.
func ExtractEapiCapture(headers http.Header, bodyBytes []byte) (CapturedHeaders, bool) {
	formData, err := url.ParseQuery(string(bodyBytes))
	if err != nil {
		return CapturedHeaders{}, false
	}
	paramsData := formData.Get("params")
	if len(paramsData) == 0 {
		return CapturedHeaders{}, false
	}

	decrypted, err := DecryptEapiAES(paramsData)
	if err != nil {
		return CapturedHeaders{}, false
	}

	parts := strings.Split(decrypted, eapiSplitTag)
	if len(parts) < 2 {
		return CapturedHeaders{}, false
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(parts[1]), &payload); err != nil {
		return CapturedHeaders{}, false
	}

	result := CapturedHeaders{}

	// 1. Extract EApiHeaders (strip per-request volatile keys like requestId).
	if rawHeader, ok := payload["header"]; ok {
		var innerHeader map[string]any
		switch h := rawHeader.(type) {
		case string:
			if len(h) > 0 {
				_ = json.Unmarshal([]byte(h), &innerHeader)
			}
		case map[string]any:
			innerHeader = h
		}

		if len(innerHeader) > 0 {
			cleaned := make(map[string]any, len(innerHeader))
			for k, v := range innerHeader {
				if isVolatileEapiHeaderKey(k) || v == nil {
					continue
				}
				cleaned[k] = v
			}
			if len(cleaned) > 0 {
				result.EApiHeaders = cleaned
			}
		}
	}

	// 2. Extract HTTP Cookies and backfill MUSIC_U / __csrf from EApiHeaders if absent.
	cookies := make(map[string]string)
	for _, cookieHeader := range headers.Values("Cookie") {
		for _, pair := range strings.Split(cookieHeader, ";") {
			cp := strings.SplitN(pair, "=", 2)
			if len(cp) != 2 {
				continue
			}
			k := strings.TrimSpace(cp[0])
			v := strings.TrimSpace(cp[1])
			if k != "" {
				cookies[k] = v
			}
		}
	}
	for _, authKey := range []string{"MUSIC_U", "__csrf"} {
		if strings.TrimSpace(cookies[authKey]) == "" && result.EApiHeaders != nil {
			if rawVal, ok := result.EApiHeaders[authKey]; ok {
				if s, ok := rawVal.(string); ok && strings.TrimSpace(s) != "" {
					cookies[authKey] = strings.TrimSpace(s)
				}
			}
		}
	}
	if len(cookies) > 0 {
		result.Cookies = cookies
	}

	// 3. Extract only User-Agent from HTTP Headers (the sole header Cirrus reads).
	if ua := strings.TrimSpace(headers.Get("User-Agent")); ua != "" {
		result.Headers = map[string]string{
			"User-Agent": ua,
		}
	}

	if result.IsEmpty() {
		return CapturedHeaders{}, false
	}
	return result, true
}

func isVolatileEapiHeaderKey(key string) bool {
	return strings.EqualFold(strings.TrimSpace(key), "requestId")
}

// DecryptEapiAES decrypts a hex-encoded AES-128-ECB EAPI params payload.
// Supports both standard PKCS#7 padding and legacy NUL-byte padding.
func DecryptEapiAES(hexData string) (string, error) {
	cipherText, err := hex.DecodeString(strings.TrimSpace(hexData))
	if err != nil {
		return "", err
	}
	if len(cipherText) == 0 || len(cipherText)%aes.BlockSize != 0 {
		return "", fmt.Errorf("invalid ciphertext length: %d", len(cipherText))
	}

	block, err := aes.NewCipher([]byte(eapiAESKey))
	if err != nil {
		return "", err
	}

	plainText := make([]byte, len(cipherText))
	for i := 0; i < len(cipherText); i += aes.BlockSize {
		block.Decrypt(plainText[i:i+aes.BlockSize], cipherText[i:i+aes.BlockSize])
	}

	plainText = stripPadding(plainText)
	return string(plainText), nil
}

func stripPadding(data []byte) []byte {
	if len(data) == 0 {
		return data
	}

	// Check valid PKCS#7 padding first.
	padLen := int(data[len(data)-1])
	if padLen > 0 && padLen <= aes.BlockSize && padLen <= len(data) {
		valid := true
		for i := len(data) - padLen; i < len(data); i++ {
			if int(data[i]) != padLen {
				valid = false
				break
			}
		}
		if valid {
			return data[:len(data)-padLen]
		}
	}

	// Fallback: trim trailing NUL bytes (for compatibility with zero-padded test payloads).
	return []byte(strings.TrimRight(string(data), "\x00"))
}
