// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"embed"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/zyno-io/sp2p/internal/signal"
)

const (
	// turnMaxTTL bounds ephemeral TURN credential lifetimes.
	turnMaxTTL = time.Hour
	// maxLinkTTL bounds how long a resumable link may live.
	maxLinkTTL = 7 * 24 * time.Hour
	// maxSenderGrace bounds how long a waiting session survives without its sender.
	maxSenderGrace = time.Hour
)

// Config holds server configuration.
type Config struct {
	Addr             string
	BaseURL          string                   // e.g., "https://sp2p.io"
	WebFS            *embed.FS                // embedded web UI files (optional)
	AgentSkill       []byte                   // embedded Agent Skill (optional)
	Version          string                   // server version (e.g., "1.0.0" or "dev")
	BuildTime        string                   // build timestamp (e.g., "2025-01-15T12:00:00Z")
	STUNServers      []signal.ICEServer       // STUN servers to advertise to clients (optional)
	StaticTURN       []signal.ICEServer       // static TURN servers with fixed credentials (optional)
	TURNGen          *TURNCredentialGenerator // ephemeral TURN credential generator (optional, mutually exclusive with StaticTURN)
	MaxSessions      int                      // global session cap (0 = default 1000)
	MaxSessionsPerIP int                      // per-IP session cap (0 = default 10)
	TrustProxy       bool                     // trust X-Forwarded-For for rate limiting (set when behind a reverse proxy)
	TrustedProxies   []string                 // immediate proxy IPs/CIDRs allowed to supply forwarding headers
	TLSCert          string                   // path to TLS certificate file (optional)
	TLSKey           string                   // path to TLS private key file (optional)
	ACME             bool                     // enable ACME auto-certificates (domain derived from BaseURL)
	ACMEEmail        string                   // contact email for ACME (optional)
	ConfigDir        string                   // directory for persistent data like ACME certs and resume.key (optional)
	LinkTTL          time.Duration            // resumable link lifetime (0 = 24h, max 7d)
	SenderGrace      time.Duration            // how long a waiting session survives without its sender (0 = 10m, max 1h)
	AppLinks         AppLinksConfig           // Universal Links, App Links and Smart App Banner (all optional)
}

// Server is the SP2P signaling server.
type Server struct {
	config          Config
	sessions        *SessionManager
	limiter         *RateLimiter
	fileInfoLimiter *RateLimiter
	desktopLimiter  *RateLimiter
	stats           *StatsTracker
	releases        *ReleaseResolver
	http            *http.Server
	certReloader    *CertReloader
	acme            *ACMEManager
	signalHandler   *SignalHandler
}

// New creates a new signaling server.
func New(cfg Config) (*Server, error) {
	if cfg.TURNGen != nil && (cfg.TURNGen.TTL <= 0 || cfg.TURNGen.TTL > turnMaxTTL) {
		return nil, fmt.Errorf("TURN credential TTL must be positive and no greater than one hour")
	}
	if len(cfg.StaticTURN) != 0 {
		slog.Warn("static TURN credentials are reusable; public relays require external allocation, bandwidth and destination limits")
	}
	if cfg.LinkTTL < 0 || cfg.LinkTTL > maxLinkTTL {
		return nil, fmt.Errorf("link TTL must be positive and no greater than 7 days")
	}
	if cfg.SenderGrace < 0 || cfg.SenderGrace > maxSenderGrace {
		return nil, fmt.Errorf("sender grace must be positive and no greater than one hour")
	}
	if err := cfg.AppLinks.normalize(); err != nil {
		return nil, fmt.Errorf("app links: %w", err)
	}
	var proxies []netip.Prefix
	for _, value := range cfg.TrustedProxies {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, aerr := netip.ParseAddr(value)
			if aerr != nil {
				return nil, fmt.Errorf("invalid trusted proxy %q: %w", value, err)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		proxies = append(proxies, prefix.Masked())
	}
	if cfg.TrustProxy && len(proxies) == 0 {
		return nil, fmt.Errorf("trust-proxy requires explicit trusted-proxies IPs/CIDRs")
	}
	resumeKey, err := loadResumeKeys(cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	sessions := NewSessionManager(cfg.MaxSessions, cfg.MaxSessionsPerIP)
	sessions.SetResumePolicy(cfg.LinkTTL, cfg.SenderGrace)

	// Build the WebSocket URL from BaseURL.
	wsURL := cfg.BaseURL
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL += "/ws"

	// Derive allowed WebSocket origins from BaseURL.
	// In dev mode (no BaseURL), allow all origins.
	var originPatterns []string
	if cfg.BaseURL != "" {
		if u, err := url.Parse(cfg.BaseURL); err == nil && u.Host != "" {
			originPatterns = []string{u.Host}
		}
	}
	if len(originPatterns) == 0 {
		originPatterns = []string{"*"}
	}

	// Create release resolver for production (non-dev) mode.
	// Start() is deferred until after all fallible constructor steps
	// to avoid leaking a polling goroutine on error.
	var resolver *ReleaseResolver
	if cfg.BaseURL != "" {
		if u, err := url.Parse(cfg.BaseURL); err == nil {
			host := u.Hostname()
			if host != "localhost" && host != "127.0.0.1" && host != "::1" {
				resolver = NewReleaseResolver()
			}
		}
	}

	stats := NewStatsTracker(cfg.ConfigDir)
	signalHandler := NewSignalHandler(sessions, cfg.Version, cfg.BaseURL, cfg.STUNServers, cfg.StaticTURN, cfg.TURNGen, resolver, originPatterns, cfg.TrustProxy, stats)
	signalHandler.trustedProxies = proxies
	signalHandler.resume = resumeKey
	fileInfoHandler := NewFileInfoHandler(sessions)

	bootstrapHandler, err := NewBootstrapHandler(cfg.BaseURL, wsURL, resolver)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	webHandler := NewWebHandler(cfg.WebFS, cfg.Version, cfg.BuildTime, cfg.BaseURL)
	webHandler.SetAppLinks(cfg.AppLinks)
	if resolver != nil {
		webHandler.SetDesktopReleases(resolver.LatestDesktopVersion)
	}
	wellKnownHandler, err := NewWellKnownHandler(cfg.AppLinks)
	if err != nil {
		return nil, fmt.Errorf("app links: %w", err)
	}

	skillHandler, err := NewSkillHandler(cfg.AgentSkill, cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("agent skill: %w", err)
	}

	// Rate limit: 30 WebSocket connections per IP per minute.
	wsLimiter := NewRateLimiter(30, time.Minute)
	wsLimiter.TrustProxy = cfg.TrustProxy
	wsLimiter.TrustedProxies = proxies

	mux := http.NewServeMux()

	// WebSocket endpoint with rate limiting.
	mux.Handle("/ws", wsLimiter.Middleware(signalHandler))

	// File-info API (encrypted metadata for receiver preview).
	fileInfoLimiter := NewRateLimiter(120, time.Minute)
	fileInfoLimiter.TrustProxy = cfg.TrustProxy
	fileInfoLimiter.TrustedProxies = proxies
	mux.Handle("/api/file-info/", fileInfoLimiter.Middleware(fileInfoHandler))

	// Desktop app update check (cached release data, never calls GitHub).
	desktopUpdateLimiter := NewRateLimiter(60, time.Minute)
	desktopUpdateLimiter.TrustProxy = cfg.TrustProxy
	desktopUpdateLimiter.TrustedProxies = proxies
	mux.Handle("/api/desktop/update", desktopUpdateLimiter.Middleware(NewDesktopUpdateHandler(resolver)))

	// Health check.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	// Binary downloads.
	mux.HandleFunc("/dl/", bootstrapHandler.ServeBinary)

	// Agent-facing documentation. These exact routes take precedence over the
	// static-file fallback below, ensuring their Markdown content type and cache
	// policy remain stable.
	mux.HandleFunc("/llms.txt", webHandler.ServeLLMs)
	mux.HandleFunc("/llms-full.txt", webHandler.ServeLLMsFull)
	mux.HandleFunc("/llm", webHandler.ServeAgentGuide)
	mux.HandleFunc("/llm.md", webHandler.ServeAgentGuide)
	mux.HandleFunc("/agents.md", webHandler.ServeAgentGuide)

	// Privacy policy of the public service. The second route keeps the static
	// fallback below from serving the file on self-hosted servers.
	mux.HandleFunc("/privacy", webHandler.ServePrivacyPage)
	mux.HandleFunc("/privacy.html", webHandler.ServePrivacyPage)

	// Agent Skills discovery (current and legacy well-known layouts).
	skillHandler.Register(mux)

	// Universal Links / App Links association files (404 unless configured).
	wellKnownHandler.Register(mux)

	// Root: curl gets send bootstrap script, browser gets send UI.
	// Non-root paths are served as static assets from the embedded web UI
	// (hashed filenames like main-abc123.js, style-abc123.css).
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.URL.Path != "/" {
			// Try serving as a static asset from the web UI.
			if webHandler.fileServer != nil {
				setAssetCacheHeaders(w, r.URL.Path)
				webHandler.fileServer.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		if isScriptClient(r) {
			bootstrapHandler.ServeSendScript(w, r)
		} else {
			webHandler.ServeSendPage(w, r)
		}
	})

	// PowerShell bootstrap scripts.
	mux.HandleFunc("/ps", func(w http.ResponseWriter, r *http.Request) {
		bootstrapHandler.ServeSendPSScript(w, r)
	})
	mux.HandleFunc("/ps/r", func(w http.ResponseWriter, r *http.Request) {
		bootstrapHandler.ServeRecvPSScript(w, r)
	})

	// Receive: curl gets recv bootstrap script, browser gets receive UI.
	mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
		if isScriptClient(r) {
			bootstrapHandler.ServeRecvScript(w, r)
		} else {
			webHandler.ServeReceivePage(w, r)
		}
	})

	tlsActive := cfg.TLSCert != "" || cfg.ACME

	// Validate base URL scheme matches TLS mode.
	if tlsActive && !strings.HasPrefix(cfg.BaseURL, "https://") {
		return nil, fmt.Errorf("base URL must use https:// when TLS or ACME is enabled (got %s)", cfg.BaseURL)
	}

	s := &Server{
		config:          cfg,
		sessions:        sessions,
		signalHandler:   signalHandler,
		limiter:         wsLimiter,
		fileInfoLimiter: fileInfoLimiter,
		desktopLimiter:  desktopUpdateLimiter,
		stats:           stats,
		releases:        resolver,
		http: &http.Server{
			Addr:              cfg.Addr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
	}

	// Set up TLS or ACME if configured.
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		cr, err := NewCertReloader(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		s.certReloader = cr
	} else if cfg.ACME {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("acme: cannot derive domain from base URL: %s", cfg.BaseURL)
		}
		cacheDir := filepath.Join(cfg.ConfigDir, "acme")
		s.acme = NewACMEManager(u.Hostname(), cfg.ACMEEmail, cacheDir)
	}

	// Start background polling now that all fallible steps have passed.
	if resolver != nil {
		resolver.Start()
	}

	return s, nil
}

// Handler returns the server's HTTP handler for use with httptest.
func (s *Server) Handler() http.Handler {
	return s.http.Handler
}

// Start starts the server.
func (s *Server) Start() error {
	slog.Info("server listening", "addr", s.config.Addr)
	switch {
	case s.acme != nil:
		go s.acme.ListenHTTP()
		s.http.TLSConfig = s.acme.TLSConfig()
		return s.http.ListenAndServeTLS("", "")
	case s.certReloader != nil:
		s.http.TLSConfig = s.certReloader.TLSConfig()
		return s.http.ListenAndServeTLS("", "")
	default:
		return s.http.ListenAndServe()
	}
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	// Tell clients the server is restarting so resumable senders reconnect.
	// Refuse new sockets first so clients don't resume into this process.
	s.signalHandler.draining.Store(true)
	s.sessions.CloseAll(ctx, websocket.StatusServiceRestart, "server restarting")
	s.sessions.Stop()
	s.limiter.Stop()
	s.fileInfoLimiter.Stop()
	s.desktopLimiter.Stop()
	s.stats.Stop()
	if s.releases != nil {
		s.releases.Stop()
	}
	if s.certReloader != nil {
		s.certReloader.Stop()
	}
	if s.acme != nil {
		s.acme.Shutdown(ctx)
	}
	return s.http.Shutdown(ctx)
}
