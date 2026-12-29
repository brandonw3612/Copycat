package proxy

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectcirrus/copycat/internal/ca"
)

func encryptEapiPKCS7(t *testing.T, plainText string) string {
	t.Helper()
	block, err := aes.NewCipher([]byte(eapiAESKey))
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	in := []byte(plainText)
	padLen := aes.BlockSize - (len(in) % aes.BlockSize)
	in = append(in, bytes.Repeat([]byte{byte(padLen)}, padLen)...)

	out := make([]byte, len(in))
	for i := 0; i < len(in); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], in[i:i+aes.BlockSize])
	}
	return hex.EncodeToString(out)
}

func encryptEapiZeroPad(t *testing.T, plainText string) string {
	t.Helper()
	block, err := aes.NewCipher([]byte(eapiAESKey))
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	in := []byte(plainText)
	if rem := len(in) % aes.BlockSize; rem != 0 {
		in = append(in, make([]byte, aes.BlockSize-rem)...)
	}
	out := make([]byte, len(in))
	for i := 0; i < len(in); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], in[i:i+aes.BlockSize])
	}
	return hex.EncodeToString(out)
}

func TestDomainMatcher(t *testing.T) {
	m := NewDomainMatcher(DefaultMitmDomains, false)

	shouldMatch := []string{
		"music.163.com",
		"music.163.com:443",
		"interface.music.163.com:443",
		"INTERFACE3.MUSIC.163.COM:443",
		"interfacepc.music.163.com",
	}
	for _, host := range shouldMatch {
		if !m.Matches(host) {
			t.Errorf("expected %q to match default MITM domains", host)
		}
	}

	shouldNotMatch := []string{
		"example.com:443",
		"163.com:443",
		"notmusic.163.com:443",
		"music.163.com.evil.com:443",
		"127.0.0.1:443",
	}
	for _, host := range shouldNotMatch {
		if m.Matches(host) {
			t.Errorf("expected %q NOT to match default MITM domains", host)
		}
	}

	all := NewDomainMatcher(nil, true)
	if !all.Matches("example.com:443") {
		t.Error("expected mitmAll matcher to match any host")
	}
}

func TestExtractEapiCapturePurificationAndBackfill(t *testing.T) {
	innerHeader := `{"os":"osx","appver":"3.0.0","buildver":20260101,"requestId":"1700000000_0001","MUSIC_U":"from-eapi-token","__csrf":"from-eapi-csrf"}`
	payloadObj := map[string]any{"header": innerHeader}
	payloadBytes, _ := json.Marshal(payloadObj)
	plain := "/api/test" + eapiSplitTag + string(payloadBytes) + eapiSplitTag + "deadbeef"

	for _, tc := range []struct {
		name string
		hex  string
	}{
		{"pkcs7", encryptEapiPKCS7(t, plain)},
		{"zeropad", encryptEapiZeroPad(t, plain)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			headers.Set("Cookie", "os=osx; NMTID=abc123")
			headers.Set("User-Agent", "CopycatTest/2.0")
			headers.Set("Accept", "*/*")
			headers.Set("Referer", "https://music.163.com")
			headers.Set("X-Custom-Noise", "should-be-dropped")

			captured, ok := ExtractEapiCapture(headers, []byte("params="+tc.hex))
			if !ok {
				t.Fatal("expected extraction to succeed")
			}
			if !captured.HasAuthCredential() {
				t.Fatal("expected HasAuthCredential=true")
			}

			// requestId must be stripped from EApiHeaders.
			if _, exists := captured.EApiHeaders["requestId"]; exists {
				t.Fatal("expected volatile requestId to be stripped from EApiHeaders")
			}
			if captured.EApiHeaders["os"] != "osx" {
				t.Fatalf("unexpected EApiHeaders.os: %v", captured.EApiHeaders["os"])
			}

			// MUSIC_U and __csrf should be backfilled into Cookies.
			if captured.Cookies["MUSIC_U"] != "from-eapi-token" {
				t.Fatalf("expected MUSIC_U backfilled into Cookies, got %q", captured.Cookies["MUSIC_U"])
			}
			if captured.Cookies["__csrf"] != "from-eapi-csrf" {
				t.Fatalf("expected __csrf backfilled into Cookies, got %q", captured.Cookies["__csrf"])
			}
			if captured.Cookies["NMTID"] != "abc123" {
				t.Fatalf("expected HTTP cookie preserved, got %q", captured.Cookies["NMTID"])
			}

			// Headers should contain ONLY User-Agent.
			if len(captured.Headers) != 1 || captured.Headers["User-Agent"] != "CopycatTest/2.0" {
				t.Fatalf("expected Headers to contain only User-Agent, got %#v", captured.Headers)
			}
		})
	}
}

func TestProxyEndToEndAuthGateAndDedupe(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer upstream.Close()

	mat, err := ca.Ensure(t.TempDir())
	if err != nil {
		t.Fatalf("ca.Ensure: %v", err)
	}

	var mu sync.Mutex
	var captures []CapturedHeaders
	captureCh := make(chan CapturedHeaders, 4)

	srv := NewServer(Config{
		Host:          "127.0.0.1",
		PreferredPort: 0,
		TLSCert:       mat.TLSCert,
		RequireAuth:   true,
		OnCaptured: func(c CapturedHeaders, _ []byte) {
			mu.Lock()
			captures = append(captures, c)
			mu.Unlock()
			captureCh <- c
		},
	})
	port, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	sendEapi := func(innerHeaderJSON, cookieHeader string) {
		t.Helper()
		payloadBytes, _ := json.Marshal(map[string]string{"header": innerHeaderJSON})
		plain := "/api/test" + eapiSplitTag + string(payloadBytes) + eapiSplitTag + "digest"
		body := "params=" + encryptEapiPKCS7(t, plain)

		rawReq := fmt.Sprintf(
			"POST %s/eapi/test HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nUser-Agent: CirrusTest/1.0\r\nAccept: application/json\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			upstream.URL,
			upstream.Listener.Addr().String(),
			cookieHeader,
			len(body),
			body,
		)
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(rawReq))
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
	}

	// 1. Anonymous request (no MUSIC_U) must be ignored when RequireAuth=true.
	sendEapi(`{"os":"osx","requestId":"1_0001"}`, "os=osx")
	select {
	case c := <-captureCh:
		t.Fatalf("expected anonymous request to be ignored, got %#v", c)
	case <-time.After(150 * time.Millisecond):
	}

	// 2. Logged-in request with requestId=1 should be captured.
	sendEapi(`{"os":"osx","appver":"3.0.0","requestId":"1_0002"}`, "MUSIC_U=secret-u; os=osx")
	select {
	case c := <-captureCh:
		if c.Cookies["MUSIC_U"] != "secret-u" {
			t.Fatalf("unexpected MUSIC_U: %q", c.Cookies["MUSIC_U"])
		}
		if _, hasReqID := c.EApiHeaders["requestId"]; hasReqID {
			t.Fatal("requestId should be stripped")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first authenticated capture")
	}

	// 3. Same credentials with a DIFFERENT requestId must be deduplicated.
	sendEapi(`{"os":"osx","appver":"3.0.0","requestId":"2_9999"}`, "MUSIC_U=secret-u; os=osx")
	select {
	case c := <-captureCh:
		t.Fatalf("expected duplicate credentials (different requestId) to be deduplicated, got %#v", c)
	case <-time.After(150 * time.Millisecond):
	}

	// 4. After ResetDedupe, the same credentials should emit again.
	srv.ResetDedupe()
	sendEapi(`{"os":"osx","appver":"3.0.0","requestId":"3_1111"}`, "MUSIC_U=secret-u; os=osx")
	select {
	case <-captureCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for capture after ResetDedupe")
	}
}
