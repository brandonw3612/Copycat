package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sync"

	"github.com/elazarl/goproxy"
)

var eapiPathPattern = regexp.MustCompile(`/eapi/`)

// Config configures a Copycat MITM proxy server instance.
type Config struct {
	Host          string
	PreferredPort int
	TLSCert       tls.Certificate
	Domains       *DomainMatcher
	UpstreamProxy *url.URL
	RequireAuth   bool
	OnCaptured    func(captured CapturedHeaders, rawJSON []byte)
	OnServerError func(err error)
}

// Server is an instance-scoped Copycat HTTP/HTTPS MITM proxy.
type Server struct {
	cfg Config

	mu               sync.Mutex
	httpServer       *http.Server
	proxy            *goproxy.ProxyHttpServer
	actualPort       int
	savedCredentials string
	started          bool
}

// NewServer creates a new proxy Server instance.
func NewServer(cfg Config) *Server {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Domains == nil {
		cfg.Domains = NewDomainMatcher(DefaultMitmDomains, false)
	}
	return &Server{cfg: cfg}
}

// Start binds the TCP listener (falling back to an ephemeral port if PreferredPort is unavailable)
// and begins serving proxy traffic in the background.
func (s *Server) Start() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return s.actualPort, nil
	}

	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.PreferredPort))
	if err != nil && s.cfg.PreferredPort != 0 {
		listener, err = net.Listen("tcp", fmt.Sprintf("%s:0", s.cfg.Host))
	}
	if err != nil {
		return 0, fmt.Errorf("listen proxy socket: %w", err)
	}

	actualPort := listener.Addr().(*net.TCPAddr).Port

	p := goproxy.NewProxyHttpServer()
	p.Verbose = false
	p.Logger = log.New(io.Discard, "", 0)

	s.applyUpstreamProxyLocked(p, s.cfg.UpstreamProxy, actualPort)

	tlsCfg := goproxy.TLSConfigFromCA(&s.cfg.TLSCert)
	mitmConnect := &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: tlsCfg}
	okConnect := &goproxy.ConnectAction{Action: goproxy.ConnectAccept}

	p.OnRequest().HandleConnect(goproxy.FuncHttpsHandler(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if s.cfg.Domains.Matches(host) {
			return mitmConnect, host
		}
		return okConnect, host
	}))

	p.OnRequest(goproxy.UrlMatches(eapiPathPattern)).DoFunc(s.handleEapiRequest)

	httpSrv := &http.Server{Handler: p}
	s.proxy = p
	s.httpServer = httpSrv
	s.actualPort = actualPort
	s.started = true

	go func() {
		if err := httpSrv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if s.cfg.OnServerError != nil {
				s.cfg.OnServerError(err)
			}
		}
	}()

	return actualPort, nil
}

// SetUpstreamProxy dynamically updates the upstream proxy used for outbound traffic and CONNECT tunnels.
// Passing nil restores direct connections.
func (s *Server) SetUpstreamProxy(upstream *url.URL) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.UpstreamProxy = upstream
	if s.proxy != nil {
		s.applyUpstreamProxyLocked(s.proxy, upstream, s.actualPort)
	}
}

func (s *Server) applyUpstreamProxyLocked(p *goproxy.ProxyHttpServer, upstream *url.URL, actualPort int) {
	if upstream != nil && isSelfProxy(upstream, s.cfg.Host, actualPort) {
		upstream = nil
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		Proxy:           http.ProxyFromEnvironment,
	}
	if upstream != nil {
		tr.Proxy = http.ProxyURL(upstream)
		p.ConnectDial = p.NewConnectDialToProxy(upstream.String())
	} else {
		tr.Proxy = nil
		p.ConnectDial = nil
	}
	p.Tr = tr
}

func isSelfProxy(u *url.URL, selfHost string, selfPort int) bool {
	if u == nil || selfPort <= 0 {
		return false
	}
	h, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return false
	}
	if portStr != fmt.Sprintf("%d", selfPort) {
		return false
	}
	return h == selfHost || h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// ResetDedupe clears the last captured payload cache so subsequent identical requests will fire again.
func (s *Server) ResetDedupe() {
	s.mu.Lock()
	s.savedCredentials = ""
	s.mu.Unlock()
}

// Shutdown gracefully stops the proxy server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	httpSrv := s.httpServer
	s.httpServer = nil
	s.proxy = nil
	s.started = false
	s.mu.Unlock()

	if httpSrv == nil {
		return nil
	}
	if err := httpSrv.Shutdown(ctx); err != nil {
		return httpSrv.Close()
	}
	return nil
}

// Close immediately closes the proxy server.
func (s *Server) Close() error {
	s.mu.Lock()
	httpSrv := s.httpServer
	s.httpServer = nil
	s.proxy = nil
	s.started = false
	s.mu.Unlock()

	if httpSrv == nil {
		return nil
	}
	return httpSrv.Close()
}

func (s *Server) handleEapiRequest(r *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	if r.Method != http.MethodPost || r.Body == nil {
		return r, nil
	}

	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		return r, nil
	}
	r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

	captured, ok := ExtractEapiCapture(r.Header, bodyBytes)
	if !ok {
		return r, nil
	}
	if s.cfg.RequireAuth && !captured.HasAuthCredential() {
		return r, nil
	}

	rawJSON, err := json.Marshal(captured)
	if err != nil {
		return r, nil
	}
	canonical := string(rawJSON)

	s.mu.Lock()
	changed := canonical != s.savedCredentials
	if changed {
		s.savedCredentials = canonical
	}
	cb := s.cfg.OnCaptured
	s.mu.Unlock()

	if changed && cb != nil {
		cb(captured, rawJSON)
	}

	return r, nil
}
