//go:build windows

package ca

import (
	"crypto/sha1"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certEncodingType = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	certFindSHA1Hash = 0x00010000
)

type cryptHashBlob struct {
	Size uint32
	Data *byte
}

var (
	modCrypt32                      = windows.NewLazySystemDLL("crypt32.dll")
	procCertFindCertificateInStore  = modCrypt32.NewProc("CertFindCertificateInStore")
	procCertAddEncodedCertToStore   = modCrypt32.NewProc("CertAddEncodedCertificateToStore")
)

// IsTrusted checks whether the certificate at certPath is installed in CurrentUser\ROOT.
func IsTrusted(certPath string) (bool, error) {
	der, _, err := LoadDER(certPath)
	if err != nil {
		return false, err
	}

	store, err := openUserRootStore(true)
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)

	return findCertBySHA1(store, der), nil
}

// Trust installs the certificate at certPath into CurrentUser\ROOT if not already present.
// Returns alreadyTrusted=true when the certificate was already installed.
func Trust(certPath string) (bool, error) {
	der, _, err := LoadDER(certPath)
	if err != nil {
		return false, err
	}

	store, err := openUserRootStore(false)
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)

	if findCertBySHA1(store, der) {
		return true, nil
	}

	r1, _, callErr := procCertAddEncodedCertToStore.Call(
		uintptr(store),
		uintptr(certEncodingType),
		uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)),
		uintptr(windows.CERT_STORE_ADD_REPLACE_EXISTING),
		0,
	)
	if r1 == 0 {
		return false, fmt.Errorf("CertAddEncodedCertificateToStore failed: %w", callErr)
	}
	return false, nil
}

func openUserRootStore(readOnly bool) (windows.Handle, error) {
	storeName, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.CERT_SYSTEM_STORE_CURRENT_USER)
	if readOnly {
		flags |= windows.CERT_STORE_READONLY_FLAG
	}
	store, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		flags,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil {
		return 0, fmt.Errorf("CertOpenStore(CurrentUser\\ROOT) failed: %w", err)
	}
	return store, nil
}

func findCertBySHA1(store windows.Handle, der []byte) bool {
	sum := sha1.Sum(der)
	blob := cryptHashBlob{
		Size: uint32(len(sum)),
		Data: &sum[0],
	}
	ctxPtr, _, _ := procCertFindCertificateInStore.Call(
		uintptr(store),
		uintptr(certEncodingType),
		0,
		uintptr(certFindSHA1Hash),
		uintptr(unsafe.Pointer(&blob)),
		0,
	)
	if ctxPtr == 0 {
		return false
	}
	_ = windows.CertFreeCertificateContext((*windows.CertContext)(unsafe.Pointer(ctxPtr)))
	return true
}
