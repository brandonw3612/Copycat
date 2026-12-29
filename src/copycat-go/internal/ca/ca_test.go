package ca

import (
	"bytes"
	"os"
	"testing"
)

func TestEnsureGeneratesAndReusesCA(t *testing.T) {
	dir := t.TempDir()

	mat1, err := Ensure(dir)
	if err != nil {
		t.Fatalf("Ensure first call failed: %v", err)
	}
	if mat1.TLSCert.Leaf == nil {
		t.Fatal("expected parsed Leaf certificate")
	}
	if !mat1.TLSCert.Leaf.IsCA {
		t.Fatal("expected IsCA=true")
	}
	if mat1.TLSCert.Leaf.Subject.CommonName != "Copycat Proxy CA" {
		t.Fatalf("unexpected CommonName: %q", mat1.TLSCert.Leaf.Subject.CommonName)
	}
	if len(mat1.TLSCert.Leaf.SubjectKeyId) == 0 {
		t.Fatal("expected non-empty SubjectKeyId")
	}

	certBytes1, err := os.ReadFile(mat1.CertPath)
	if err != nil {
		t.Fatalf("read cert1: %v", err)
	}

	// Second call should reuse the exact same CA files.
	mat2, err := Ensure(dir)
	if err != nil {
		t.Fatalf("Ensure second call failed: %v", err)
	}
	certBytes2, err := os.ReadFile(mat2.CertPath)
	if err != nil {
		t.Fatalf("read cert2: %v", err)
	}
	if !bytes.Equal(certBytes1, certBytes2) {
		t.Fatal("expected Ensure to reuse existing CA certificate")
	}

	der, parsed, err := LoadDER(mat1.CertPath)
	if err != nil {
		t.Fatalf("LoadDER failed: %v", err)
	}
	if len(der) == 0 || parsed.SerialNumber.Cmp(mat1.TLSCert.Leaf.SerialNumber) != 0 {
		t.Fatal("LoadDER did not match generated certificate")
	}
}
