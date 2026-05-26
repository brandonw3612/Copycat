package main

/*
#include <stdlib.h>

typedef void (*HeadersCapturedCallback)(const char* jsonStr);

static inline void invoke_callback(HeadersCapturedCallback cb, const char* jsonStr) {
    if (cb != NULL) {
        cb(jsonStr);
    }
}
*/
import "C"

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/elazarl/goproxy"
)

const (
	aesKey   = "e82ckenh8dichen8"
	splitTag = "-36cd479b6b5-"
)

var (
	captureCallback  C.HeadersCapturedCallback
	savedCredentials string
	mu               sync.Mutex
	activeServer     *http.Server
)

//export RegisterCallback
func RegisterCallback(cb C.HeadersCapturedCallback) {
	captureCallback = cb
}

//export StartProxy
func StartProxy(preferredPort C.int, certFolderPath *C.char) C.int {
	port := int(preferredPort)
	folderPath := C.GoString(certFolderPath)

	if err := setupCA(folderPath); err != nil {
		return -1
	}

	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return -1
		}
	}
	actualPort := listener.Addr().(*net.TCPAddr).Port

	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = false

	proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)
	proxy.OnRequest(goproxy.UrlMatches(regexp.MustCompile(`/eapi/`))).DoFunc(handleEapiRequest)

	mu.Lock()
	activeServer = &http.Server{
		Handler: proxy,
	}
	mu.Unlock()

	go func() {
		if err := activeServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Printf("Proxy server stopped with error: %v\n", err)
		}
	}()

	return C.int(actualPort)
}

//export StopProxy
func StopProxy() {
	mu.Lock()
	defer mu.Unlock()

	if activeServer != nil {
		_ = activeServer.Close()
		activeServer = nil
	}
}

func setupCA(certDir string) error {
	if err := os.MkdirAll(certDir, 0755); err != nil {
		return err
	}

	certPath := filepath.Join(certDir, "copycat_ca.crt")
	keyPath := filepath.Join(certDir, "copycat_ca.key")

	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}

		template := x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject: pkix.Name{
				Organization: []string{"Copycat Proxy CA"},
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}

		derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
		if err != nil {
			return err
		}

		certOut, err := os.Create(certPath)
		if err != nil {
			return err
		}
		pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
		certOut.Close()

		keyOut, err := os.Create(keyPath)
		if err != nil {
			return err
		}
		pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
		keyOut.Close()
	}

	goproxyCa, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	if goproxyCa.Leaf, err = x509.ParseCertificate(goproxyCa.Certificate[0]); err != nil {
		return err
	}

	goproxy.GoproxyCa = goproxyCa
	goproxy.OkConnect = &goproxy.ConnectAction{Action: goproxy.ConnectAccept, TLSConfig: goproxy.TLSConfigFromCA(&goproxyCa)}
	goproxy.MitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&goproxyCa)}
	goproxy.HTTPMitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectHTTPMitm, TLSConfig: goproxy.TLSConfigFromCA(&goproxyCa)}
	goproxy.RejectConnect = &goproxy.ConnectAction{Action: goproxy.ConnectReject, TLSConfig: goproxy.TLSConfigFromCA(&goproxyCa)}

	return nil
}

func handleEapiRequest(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	if r.Method != http.MethodPost || r.Body == nil {
		return r, nil
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		return r, nil
	}
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	formData, err := url.ParseQuery(string(bodyBytes))
	if err != nil {
		return r, nil
	}
	paramsData := formData.Get("params")
	if len(paramsData) == 0 {
		return r, nil
	}

	decrypted, err := decryptNceAes(paramsData)
	if err != nil {
		return r, nil
	}

	parts := strings.Split(decrypted, splitTag)
	if len(parts) < 2 {
		return r, nil
	}

	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(parts[1]), &payload); err != nil {
		return r, nil
	}

	result := make(map[string]interface{})

	if headerStr, ok := payload["header"].(string); ok && len(headerStr) > 0 {
		var innerHeader map[string]interface{}
		if err := json.Unmarshal([]byte(headerStr), &innerHeader); err == nil {
			result["EApiHeaders"] = innerHeader
		}
	}

	cookies := make(map[string]string)
	if cookieHeader := r.Header.Get("Cookie"); len(cookieHeader) > 0 {
		cookiePairs := strings.Split(cookieHeader, ";")
		for _, pair := range cookiePairs {
			cp := strings.SplitN(pair, "=", 2)
			if len(cp) == 2 {
				cookies[strings.TrimSpace(cp[0])] = strings.TrimSpace(cp[1])
			}
		}
	}
	if len(cookies) > 0 {
		result["Cookies"] = cookies
	}

	headers := make(map[string]string)
	for name, values := range r.Header {
		key := strings.ToLower(name)
		if !strings.HasPrefix(key, "sec-") &&
			key != "content-length" && key != "content-type" &&
			key != "x-anticheattoken" && key != "cookie" && key != "host" {
			headers[name] = values[0]
		}
	}
	if len(headers) > 0 {
		result["Headers"] = headers
	}

	if len(result) > 0 {
		resultJSON, _ := json.Marshal(result)
		resultStr := string(resultJSON)

		mu.Lock()
		if resultStr != savedCredentials {
			savedCredentials = resultStr
			triggerCallback(resultStr)
		}
		mu.Unlock()
	}

	return r, nil
}

func triggerCallback(jsonStr string) {
	if captureCallback != nil {
		cStr := C.CString(jsonStr)
		C.invoke_callback(captureCallback, cStr)
		C.free(unsafe.Pointer(cStr))
	}
}

func decryptNceAes(hexData string) (string, error) {
	cipherText, err := hex.DecodeString(hexData)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher([]byte(aesKey))
	if err != nil {
		return "", err
	}

	if len(cipherText)%aes.BlockSize != 0 {
		return "", fmt.Errorf("invalid ciphertext length")
	}

	plainText := make([]byte, len(cipherText))
	for i := 0; i < len(cipherText); i += aes.BlockSize {
		block.Decrypt(plainText[i:i+aes.BlockSize], cipherText[i:i+aes.BlockSize])
	}

	return strings.TrimRight(string(plainText), "\x00"), nil
}

func main() {}
