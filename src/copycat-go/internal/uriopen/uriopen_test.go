package uriopen

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/url"
	"strings"
	"testing"
)

func TestValidateScheme(t *testing.T) {
	valid := []string{
		"cirrus://copycat?state=abc",
		"my-app://auth/callback?data={payload}",
	}
	for _, u := range valid {
		if _, err := ValidateScheme(u); err != nil {
			t.Errorf("expected %q to be valid, got error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"not-a-uri",
		"http://example.com",
		"https://example.com",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ms-msdt:/id",
	}
	for _, u := range invalid {
		if _, err := ValidateScheme(u); err == nil {
			t.Errorf("expected %q to be rejected", u)
		}
	}
}

func TestBuildHandoffURIBase64URL(t *testing.T) {
	payload := []byte(`{"Cookies":{"MUSIC_U":"tok123"},"Headers":{"User-Agent":"Cirrus/1.0"}}`)

	got, err := BuildHandoffURI("cirrus://copycat/callback?state=nonce42", payload, EncodingBase64URL, "")
	if err != nil {
		t.Fatalf("BuildHandoffURI failed: %v", err)
	}

	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse built URI: %v", err)
	}
	q := parsed.Query()
	if q.Get("state") != "nonce42" {
		t.Fatalf("expected state preserved, got %q", q.Get("state"))
	}
	if q.Get("v") != "1" || q.Get("encoding") != EncodingBase64URL {
		t.Fatalf("unexpected metadata query params: %v", q)
	}
	if q.Get("sig") != "" {
		t.Fatalf("expected no sig when pairingCode is empty, got %q", q.Get("sig"))
	}

	decoded, err := base64.RawURLEncoding.DecodeString(q.Get("payload"))
	if err != nil {
		t.Fatalf("decode base64url: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("round-trip mismatch: got %s, want %s", decoded, payload)
	}
}

func TestBuildHandoffURIWithPairingCodeSignature(t *testing.T) {
	payload := []byte(`{"Cookies":{"MUSIC_U":"tok123"},"Headers":{"User-Agent":"Cirrus/1.0"}}`)
	pairingCode := "847291"

	got, err := BuildHandoffURI("cirrus://copycat/callback", payload, EncodingBase64URL, pairingCode)
	if err != nil {
		t.Fatalf("BuildHandoffURI signed failed: %v", err)
	}

	if strings.Contains(got, pairingCode) {
		t.Fatalf("pairing code must not appear in plaintext URI: %q", got)
	}

	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse signed URI: %v", err)
	}
	q := parsed.Query()
	encodedPayload := q.Get("payload")
	sig := q.Get("sig")
	if sig == "" {
		t.Fatal("expected non-empty sig query parameter")
	}
	if !VerifyPayloadSignature(encodedPayload, pairingCode, sig) {
		t.Fatal("expected signature verification to succeed")
	}
	if VerifyPayloadSignature(encodedPayload, "000000", sig) {
		t.Fatal("expected wrong pairing code to fail signature verification")
	}
	if VerifyPayloadSignature(encodedPayload+"A", pairingCode, sig) {
		t.Fatal("expected tampered payload to fail signature verification")
	}
}

func TestBuildHandoffURIGzipAndTemplate(t *testing.T) {
	payload := []byte(`{"EApiHeaders":{"os":"pc"},"Cookies":{"MUSIC_U":"tok123"},"Headers":{"User-Agent":"UA"}}`)

	got, err := BuildHandoffURI("cirrus://copycat?state=xyz&data={payload}&mac={sig}", payload, EncodingGzipBase64URL, "pair-secret")
	if err != nil {
		t.Fatalf("BuildHandoffURI gzip failed: %v", err)
	}

	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse URI: %v", err)
	}
	encodedData := parsed.Query().Get("data")
	mac := parsed.Query().Get("mac")
	if !VerifyPayloadSignature(encodedData, "pair-secret", mac) {
		t.Fatal("expected template {sig} verification to succeed")
	}

	rawCompressed, err := base64.RawURLEncoding.DecodeString(encodedData)
	if err != nil {
		t.Fatalf("decode gzip base64url: %v", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(rawCompressed))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gz.Close()
	decompressed, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	if !bytes.Equal(decompressed, payload) {
		t.Fatalf("gzip round-trip mismatch: got %s, want %s", decompressed, payload)
	}

	if _, err := BuildHandoffURI("cirrus://copycat?data={payload}&mac={sig}", payload, EncodingBase64URL, ""); err == nil {
		t.Fatal("expected error when {sig} placeholder is used without pairing code")
	}
}
