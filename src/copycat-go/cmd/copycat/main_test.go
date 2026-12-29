package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectcirrus/copycat/internal/protocol"
	"github.com/projectcirrus/copycat/internal/proxy"
	"github.com/projectcirrus/copycat/internal/uriopen"
)

func sendProxyEapiRequest(proxyPort int, upstreamURL, upstreamHost, cookieHeader, innerHeaderJSON string) error {
	payloadBytes, _ := json.Marshal(map[string]string{"header": innerHeaderJSON})
	plain := "/api/test-36cd479b6b5-" + string(payloadBytes) + "-36cd479b6b5-digest"
	body := "params=" + encryptTestEapiNoT(plain)

	rawReq := fmt.Sprintf(
		"POST %s/eapi/test HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nUser-Agent: CopycatCLITest/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		upstreamURL,
		upstreamHost,
		cookieHeader,
		len(body),
		body,
	)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		return fmt.Errorf("write request: %w", err)
	}
	buf := make([]byte, 512)
	_, _ = conn.Read(buf)
	return nil
}

func encryptTestEapiNoT(plainText string) string {
	block, err := aes.NewCipher([]byte("e82ckenh8dichen8"))
	if err != nil {
		panic(err)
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

func TestServeNDJSONLifecycle(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer upstream.Close()

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	var stderrBuf bytes.Buffer

	exitCh := make(chan int, 1)
	go func() {
		code := run(
			[]string{"serve", "--port", "0", "--cert-dir", t.TempDir()},
			stdinR,
			stdoutW,
			&stderrBuf,
		)
		_ = stdoutW.Close()
		exitCh <- code
	}()

	scanner := bufio.NewScanner(stdoutR)
	readEvent := func() protocol.Event {
		t.Helper()
		if !scanner.Scan() {
			t.Fatalf("unexpected EOF reading stdout (err=%v, stderr=%s)", scanner.Err(), stderrBuf.String())
		}
		var ev protocol.Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal event %q: %v", scanner.Text(), err)
		}
		return ev
	}

	readyEv := readEvent()
	if readyEv.Type != protocol.EventReady || readyEv.Port <= 0 {
		t.Fatalf("unexpected ready event: %#v", readyEv)
	}

	reqErrCh := make(chan error, 1)
	go func() {
		reqErrCh <- sendProxyEapiRequest(
			readyEv.Port,
			upstream.URL,
			upstream.Listener.Addr().String(),
			"MUSIC_U=cli-token; os=osx",
			`{"os":"osx","appver":"3.0.0","requestId":"99_0001"}`,
		)
	}()

	headersEv := readEvent()
	if headersEv.Type != protocol.EventHeaders {
		t.Fatalf("expected headers event, got %#v", headersEv)
	}

	var captured proxy.CapturedHeaders
	if err := json.Unmarshal(headersEv.Data, &captured); err != nil {
		t.Fatalf("unmarshal captured headers: %v", err)
	}
	if captured.Cookies["MUSIC_U"] != "cli-token" {
		t.Fatalf("unexpected MUSIC_U: %q", captured.Cookies["MUSIC_U"])
	}
	if captured.Headers["User-Agent"] != "CopycatCLITest/1.0" {
		t.Fatalf("unexpected User-Agent: %#v", captured.Headers)
	}

	if reqErr := <-reqErrCh; reqErr != nil {
		t.Fatalf("sendProxyEapiRequest: %v", reqErr)
	}

	// Closing stdin simulates host process exit and must trigger clean shutdown.
	_ = stdinW.Close()

	stoppedEv := readEvent()
	if stoppedEv.Type != protocol.EventStopped || stoppedEv.Reason != "stdin_eof" {
		t.Fatalf("expected stopped(stdin_eof) event, got %#v", stoppedEv)
	}

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr=%s)", code, stderrBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for serve command to exit after stdin EOF")
	}
}

func TestHandoffDryRunEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer upstream.Close()

	// Find a free port so we know where handoff will listen.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}
	freePort := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	var stdoutBuf, stderrBuf bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		code := run(
			[]string{
				"handoff",
				"--uri", "cirrus://copycat/callback",
				"--code", "847291",
				"--port", fmt.Sprintf("%d", freePort),
				"--cert-dir", t.TempDir(),
				"--auto-trust=false",
				"--system-proxy=false",
				"--dry-run",
				"--timeout", "10s",
			},
			nil,
			&stdoutBuf,
			&stderrBuf,
		)
		exitCh <- code
	}()

	// Wait briefly until the proxy listener is accepting connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", freePort), 100*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := sendProxyEapiRequest(
		freePort,
		upstream.URL,
		upstream.Listener.Addr().String(),
		"MUSIC_U=uwp-secret; __csrf=csrf99",
		`{"os":"pc","appver":"3.0.1","requestId":"1_0001"}`,
	); err != nil {
		t.Fatalf("sendProxyEapiRequest: %v", err)
	}

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("handoff exited with %d, stderr=%s", code, stderrBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for handoff to complete, stderr=%s", stderrBuf.String())
	}

	uriStr := strings.TrimSpace(stdoutBuf.String())
	if strings.Contains(uriStr, "847291") {
		t.Fatalf("pairing code leaked in plaintext URI: %q", uriStr)
	}
	parsed, err := url.Parse(uriStr)
	if err != nil {
		t.Fatalf("parse dry-run URI %q: %v", uriStr, err)
	}
	encodedPayload := parsed.Query().Get("payload")
	sig := parsed.Query().Get("sig")
	if parsed.Scheme != "cirrus" || !uriopen.VerifyPayloadSignature(encodedPayload, "847291", sig) {
		t.Fatalf("unexpected or invalidly signed handoff URI: %q", uriStr)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}

	var captured proxy.CapturedHeaders
	if err := json.Unmarshal(decoded, &captured); err != nil {
		t.Fatalf("unmarshal payload JSON: %v", err)
	}
	if captured.Cookies["MUSIC_U"] != "uwp-secret" || captured.Cookies["__csrf"] != "csrf99" {
		t.Fatalf("unexpected cookies in handoff payload: %#v", captured.Cookies)
	}
	if captured.Headers["User-Agent"] != "CopycatCLITest/1.0" {
		t.Fatalf("unexpected headers in handoff payload: %#v", captured.Headers)
	}
}
