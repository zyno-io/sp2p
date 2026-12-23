// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	sp2p "github.com/zyno-io/sp2p"
	"github.com/zyno-io/sp2p/internal/server"
	sigsignal "github.com/zyno-io/sp2p/internal/signal"
)

var version = "dev"
var buildTime string      // set via ldflags (e.g., "2025-01-15T12:00:00Z")
var defaultBaseURL string // set via ldflags for release builds

func main() {
	base := "http://localhost:8080"
	if defaultBaseURL != "" {
		base = defaultBaseURL
	}

	addr := flag.String("addr", envOr("SP2P_ADDR", ":8080"), "listen address (env: SP2P_ADDR)")
	baseURL := flag.String("base-url", envOr("SP2P_BASE_URL", base), "public base URL (env: SP2P_BASE_URL)")
	turnServers := flag.String("turn-servers", envOr("SP2P_TURN_SERVERS", ""), "comma-separated TURN server URLs (env: SP2P_TURN_SERVERS)")
	turnUsername := flag.String("turn-username", envOr("SP2P_TURN_USERNAME", ""), "TURN static username (env: SP2P_TURN_USERNAME)")
	turnPassword := flag.String("turn-password", envOr("SP2P_TURN_PASSWORD", ""), "TURN static password (env: SP2P_TURN_PASSWORD)")
	turnSecret := flag.String("turn-secret", envOr("SP2P_TURN_SECRET", ""), "shared secret for ephemeral TURN credentials (env: SP2P_TURN_SECRET)")
	turnTTL := flag.String("turn-ttl", envOr("SP2P_TURN_TTL", "5m"), "TTL for ephemeral TURN credentials (env: SP2P_TURN_TTL)")
	trustProxy := flag.Bool("trust-proxy", envBool("SP2P_TRUST_PROXY"), "trust X-Forwarded-For for rate limiting (env: SP2P_TRUST_PROXY)")
	trustedProxies := flag.String("trusted-proxies", envOr("SP2P_TRUSTED_PROXIES", ""), "comma-separated trusted proxy IPs/CIDRs (env: SP2P_TRUSTED_PROXIES)")
	tlsCert := flag.String("tls-cert", envOr("SP2P_TLS_CERT", ""), "TLS certificate file (env: SP2P_TLS_CERT)")
	tlsKey := flag.String("tls-key", envOr("SP2P_TLS_KEY", ""), "TLS private key file (env: SP2P_TLS_KEY)")
	acme := flag.Bool("acme", envBool("SP2P_ACME"), "enable ACME auto-certificates, domain derived from --base-url (env: SP2P_ACME)")
	acmeEmail := flag.String("acme-email", envOr("SP2P_ACME_EMAIL", ""), "contact email for ACME (env: SP2P_ACME_EMAIL)")
	maxSessions := flag.Int("max-sessions", envInt("SP2P_MAX_SESSIONS", 0), "global session cap, 0 = default 1000 (env: SP2P_MAX_SESSIONS)")
	maxSessionsPerIP := flag.Int("max-sessions-per-ip", envInt("SP2P_MAX_SESSIONS_PER_IP", 0), "per-IP session cap, 0 = default 10 (env: SP2P_MAX_SESSIONS_PER_IP)")
	configDir := flag.String("config-dir", envOr("SP2P_CONFIG_DIR", defaultConfigDir()), "directory for persistent data like ACME certs (env: SP2P_CONFIG_DIR)")
	linkTTL := flag.String("link-ttl", envOr("SP2P_LINK_TTL", "24h"), "how long a resumable share link stays valid, max 168h (env: SP2P_LINK_TTL)")
	senderGrace := flag.String("sender-grace", envOr("SP2P_SENDER_GRACE", "10m"), "how long to keep a session after its sender socket drops, max 1h; the sender can still re-create the link until -link-ttl (env: SP2P_SENDER_GRACE)")
	appleAppIDs := flag.String("apple-app-ids", envOr("SP2P_APPLE_APP_IDS", ""), "comma-separated Apple app IDs (TEAMID.bundle) for /.well-known/apple-app-site-association Universal Links (env: SP2P_APPLE_APP_IDS)")
	appleAppClipIDs := flag.String("apple-appclip-ids", envOr("SP2P_APPLE_APPCLIP_IDS", ""), "comma-separated Apple App Clip IDs for the association file (env: SP2P_APPLE_APPCLIP_IDS)")
	appleAppStoreID := flag.String("apple-app-store-id", envOr("SP2P_APPLE_APP_STORE_ID", ""), "numeric App Store ID; enables the iOS Smart App Banner and App Store link (env: SP2P_APPLE_APP_STORE_ID)")
	androidPackage := flag.String("android-package", envOr("SP2P_ANDROID_PACKAGE", ""), "Android package name for /.well-known/assetlinks.json App Links (env: SP2P_ANDROID_PACKAGE)")
	androidListed := flag.Bool("android-play-listing", envBool("SP2P_ANDROID_PLAY_LISTING"), "the Android app is public on Google Play: link to it on the receive page (env: SP2P_ANDROID_PLAY_LISTING)")
	androidCertSHA256 := flag.String("android-cert-sha256", envOr("SP2P_ANDROID_CERT_SHA256", ""), "comma-separated SHA-256 signing certificate fingerprints, 32 colon-separated uppercase hex bytes (env: SP2P_ANDROID_CERT_SHA256)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: sp2p-server [flags]\n\nResume tokens are signed with <config-dir>/resume.key (created on first start).\nSP2P_RESUME_KEY (base64, 32 bytes) overrides the key file; SP2P_RESUME_KEY_PREV\nstill accepts tokens signed by a previous key.\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	linkTTLDur, err := time.ParseDuration(*linkTTL)
	if err != nil {
		slog.Error("invalid --link-ttl", "err", err)
		os.Exit(1)
	}
	if linkTTLDur <= 0 || linkTTLDur > 7*24*time.Hour {
		slog.Error("--link-ttl must be positive and at most 168h")
		os.Exit(1)
	}
	senderGraceDur, err := time.ParseDuration(*senderGrace)
	if err != nil {
		slog.Error("invalid --sender-grace", "err", err)
		os.Exit(1)
	}
	if senderGraceDur <= 0 || senderGraceDur > time.Hour {
		slog.Error("--sender-grace must be positive and at most one hour")
		os.Exit(1)
	}

	// Validate TURN credential modes are mutually exclusive.
	if *turnSecret != "" && (*turnUsername != "" || *turnPassword != "") {
		slog.Error("--turn-secret and --turn-username/--turn-password are mutually exclusive")
		os.Exit(1)
	}

	// Validate mutual exclusivity of TLS modes.
	if (*tlsCert != "" || *tlsKey != "") && *acme {
		slog.Error("--tls-cert/--tls-key and --acme are mutually exclusive")
		os.Exit(1)
	}
	if (*tlsCert != "") != (*tlsKey != "") {
		slog.Error("both --tls-cert and --tls-key must be provided together")
		os.Exit(1)
	}
	if *acme && *configDir == "" {
		slog.Error("--config-dir is required when --acme is enabled")
		os.Exit(1)
	}

	// Default to :443 when TLS is active and addr wasn't explicitly set.
	tlsActive := *tlsCert != "" || *acme
	if tlsActive && *addr == ":8080" && envOr("SP2P_ADDR", "") == "" {
		*addr = ":443"
	}

	slog.Info("starting", "version", version)

	// Split TURN server URLs and build STUN/TURN configuration.
	var turnURLs []string
	if *turnServers != "" {
		for _, u := range strings.Split(*turnServers, ",") {
			turnURLs = append(turnURLs, strings.TrimSpace(u))
		}
	}

	// Separate STUN and TURN URLs.
	var stunURLs, turnOnlyURLs []string
	for _, u := range turnURLs {
		if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
			turnOnlyURLs = append(turnOnlyURLs, u)
		} else {
			stunURLs = append(stunURLs, u)
		}
	}

	var stunServers []sigsignal.ICEServer
	if len(stunURLs) > 0 {
		stunServers = append(stunServers, sigsignal.ICEServer{URLs: stunURLs})
	}

	var staticTURN []sigsignal.ICEServer
	var turnGen *server.TURNCredentialGenerator

	if *turnSecret != "" && len(turnOnlyURLs) > 0 {
		ttl, err := time.ParseDuration(*turnTTL)
		if err != nil {
			slog.Error("invalid --turn-ttl", "err", err)
			os.Exit(1)
		}
		if ttl <= 0 || ttl > time.Hour {
			slog.Error("--turn-ttl must be positive and at most one hour")
			os.Exit(1)
		}
		turnGen = &server.TURNCredentialGenerator{
			URLs:   turnOnlyURLs,
			Secret: *turnSecret,
			TTL:    ttl,
		}
		slog.Info("TURN servers configured (ephemeral credentials)", "urls", turnOnlyURLs, "ttl", ttl)
	} else if len(turnOnlyURLs) > 0 {
		staticTURN = append(staticTURN, sigsignal.ICEServer{
			URLs:       turnOnlyURLs,
			Username:   *turnUsername,
			Credential: *turnPassword,
		})
		slog.Info("TURN servers configured (static credentials)", "urls", turnOnlyURLs)
	}

	webFS := sp2p.WebFS
	srv, err := server.New(server.Config{
		Addr:             *addr,
		BaseURL:          *baseURL,
		WebFS:            &webFS,
		AgentSkill:       sp2p.AgentSkill,
		Version:          version,
		BuildTime:        buildTime,
		STUNServers:      stunServers,
		StaticTURN:       staticTURN,
		TURNGen:          turnGen,
		MaxSessions:      *maxSessions,
		MaxSessionsPerIP: *maxSessionsPerIP,
		TrustProxy:       *trustProxy,
		TrustedProxies:   strings.Split(*trustedProxies, ","),
		TLSCert:          *tlsCert,
		TLSKey:           *tlsKey,
		ACME:             *acme,
		ACMEEmail:        *acmeEmail,
		ConfigDir:        *configDir,
		LinkTTL:          linkTTLDur,
		SenderGrace:      senderGraceDur,
		AppLinks: server.AppLinksConfig{
			AppleAppIDs:       splitList(*appleAppIDs),
			AppleAppClipIDs:   splitList(*appleAppClipIDs),
			AppleAppStoreID:   *appleAppStoreID,
			AndroidPackage:    *androidPackage,
			AndroidListed:     *androidListed,
			AndroidCertSHA256: splitList(*androidCertSHA256),
		},
	})
	if err != nil {
		slog.Error("server init failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := srv.Start(); err != nil {
			slog.Error("server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
}

func defaultConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "sp2p")
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string) bool {
	v, _ := strconv.ParseBool(os.Getenv(key))
	return v
}
