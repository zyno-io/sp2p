// SPDX-License-Identifier: MIT

package server

import (
	"embed"
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// WebHandler serves the web UI from embedded files.
type WebHandler struct {
	distFS     fs.FS
	fileServer http.Handler
	version    string
	buildTime  string
	baseURL    string
	appLinks   AppLinksConfig
	// desktopVersion reports the latest desktop release for an OS ("darwin",
	// "windows"); empty when none is published. Optional.
	desktopVersion func(clientOS string) string
}

// NewWebHandler creates a web handler serving from an embed.FS.
// If webFS is nil or the dist directory is empty, it serves a placeholder.
func NewWebHandler(webFS *embed.FS, version, buildTime, baseURL string) *WebHandler {
	h := &WebHandler{version: version, buildTime: buildTime, baseURL: strings.TrimRight(baseURL, "/")}

	if webFS == nil {
		return h
	}

	sub, err := fs.Sub(*webFS, "web/dist")
	if err != nil {
		return h
	}
	h.useFS(sub)
	return h
}

// useFS serves from sub if it has content.
func (h *WebHandler) useFS(sub fs.FS) {

	// Verify the dist directory has content.
	entries, err := fs.ReadDir(sub, ".")
	if err != nil || len(entries) == 0 {
		return
	}

	h.distFS = sub
	h.fileServer = http.FileServer(http.FS(sub))
}

// SetDesktopReleases supplies the lookup used to advertise desktop installers
// on the receive page only once a release exists.
func (h *WebHandler) SetDesktopReleases(latest func(clientOS string) string) {
	h.desktopVersion = latest
}

// SetAppLinks supplies the optional app-store configuration injected into the
// HTML (Smart App Banner and store links on the receive page). The config is
// expected to be validated already.
func (h *WebHandler) SetAppLinks(cfg AppLinksConfig) { h.appLinks = cfg }

// injectHTMLPlaceholders replaces version/build-time placeholders and the
// server URL (used by absolute Open Graph URLs) in HTML. With no base URL
// configured the URLs stay root-relative.
func (h *WebHandler) injectHTMLPlaceholders(data []byte) []byte {
	s := string(data)
	s = strings.ReplaceAll(s, "<!--SP2P_VERSION-->", html.EscapeString(h.version))
	s = strings.ReplaceAll(s, "<!--SP2P_BUILD_TIME-->", html.EscapeString(h.buildTime))
	s = strings.ReplaceAll(s, "{{SP2P_SERVER_URL}}", html.EscapeString(h.baseURL))
	// The Smart App Banner deliberately has no app-argument: that would put the
	// transfer code in the URL.
	banner := ""
	if h.appLinks.AppleAppStoreID != "" {
		banner = `<meta name="apple-itunes-app" content="app-id=` + html.EscapeString(h.appLinks.AppleAppStoreID) + `">`
	}
	s = strings.ReplaceAll(s, "<!--SP2P_APPLE_BANNER-->", banner)
	s = strings.ReplaceAll(s, "{{SP2P_APPLE_APP_STORE_ID}}", html.EscapeString(h.appLinks.AppleAppStoreID))
	dmg, exe := "", ""
	if h.desktopVersion != nil {
		if h.desktopVersion("darwin") != "" {
			dmg = "sp2p-desktop_darwin_universal.dmg"
		}
		if h.desktopVersion("windows") != "" {
			exe = "sp2p-desktop_windows_amd64.exe"
		}
	}
	s = strings.ReplaceAll(s, "{{SP2P_DESKTOP_ASSET_DARWIN}}", html.EscapeString(dmg))
	s = strings.ReplaceAll(s, "{{SP2P_DESKTOP_ASSET_WINDOWS}}", html.EscapeString(exe))
	// The page links to Google Play when it has a package, so leave it out until
	// the app is public there. App Links work without it.
	pkg := ""
	if h.appLinks.AndroidListed {
		pkg = h.appLinks.AndroidPackage
	}
	s = strings.ReplaceAll(s, "{{SP2P_ANDROID_PACKAGE}}", html.EscapeString(pkg))
	return []byte(s)
}

// ServeSendPage serves the web send UI.
func (h *WebHandler) ServeSendPage(w http.ResponseWriter, r *http.Request) {
	if h.distFS == nil {
		servePlaceholder(w, "SP2P", "Web UI not built. Run <code>make build-web</code> first.")
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Link", `</llms.txt>; rel="describedby"; type="text/markdown"`)
	h.serveHTML(w, r, "index.html")
}

// ServeReceivePage serves the web receive UI.
func (h *WebHandler) ServeReceivePage(w http.ResponseWriter, r *http.Request) {
	if h.distFS == nil {
		servePlaceholder(w, "SP2P Receive", "Web UI not built.")
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Link", `</llms.txt>; rel="describedby"; type="text/markdown"`)
	h.serveHTML(w, r, "receive.html")
}

// publicServiceHost is the service that the privacy policy covers.
const publicServiceHost = "sp2p.io"

// ServePrivacyPage serves the privacy policy. It covers the public service
// only, so a self-hosted server, whose operator is responsible for its own
// policy, answers 404.
func (h *WebHandler) ServePrivacyPage(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	u, err := url.Parse(h.baseURL)
	if err != nil || u.Hostname() != publicServiceHost || h.distFS == nil {
		http.NotFound(w, r)
		return
	}
	h.serveHTML(w, r, "privacy.html")
}

// ServeLLMs serves the concise LLM-oriented site index.
func (h *WebHandler) ServeLLMs(w http.ResponseWriter, r *http.Request) {
	h.serveMarkdown(w, r, "llms.txt")
}

// ServeAgentGuide serves the canonical agent workflow guide. /llm is the
// short, copyable URL intended for agent handoffs; /agents.md is an alias for
// clients that prefer an explicit Markdown filename.
func (h *WebHandler) ServeAgentGuide(w http.ResponseWriter, r *http.Request) {
	h.serveMarkdown(w, r, "llm.md")
}

// ServeLLMsFull serves a conventional full-context companion document.
func (h *WebHandler) ServeLLMsFull(w http.ResponseWriter, r *http.Request) {
	h.serveMarkdown(w, r, "llms-full.txt")
}

// ServeAsset serves static assets (CSS, JS, etc.).
func (h *WebHandler) ServeAsset(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if h.fileServer == nil {
		http.NotFound(w, r)
		return
	}
	// Strip /assets/ prefix — files are in the root of web/dist/.
	r.URL.Path = strings.TrimPrefix(r.URL.Path, "/assets")
	h.fileServer.ServeHTTP(w, r)
}

// serveHTML serves an HTML file with version placeholder injection.
func (h *WebHandler) serveHTML(w http.ResponseWriter, r *http.Request, name string) {
	data, err := fs.ReadFile(h.distFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(h.injectHTMLPlaceholders(data))
}

func (h *WebHandler) serveMarkdown(w http.ResponseWriter, r *http.Request, name string) {
	if h.distFS == nil {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(h.distFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Write(h.injectAgentGuidePlaceholders(data))
}

func (h *WebHandler) injectAgentGuidePlaceholders(data []byte) []byte {
	return []byte(strings.ReplaceAll(string(data), "{{SP2P_SERVER_URL}}", h.baseURL))
}

func servePlaceholder(w http.ResponseWriter, title, body string) {
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Title is escaped; body is trusted static HTML from callers.
	w.Write([]byte(`<!DOCTYPE html><html><body><h1>` + html.EscapeString(title) + `</h1><p>` + body + `</p></body></html>`))
}

// hashedAssetPattern matches filenames with a content hash (e.g., main-IMLNX3OE.js,
// or a bundled font such as jetbrains-mono-latin-wght-normal-ABCD1234.woff2).
var hashedAssetPattern = regexp.MustCompile(`-[A-Z0-9]{8}\.((js|css)(\.map)?|woff2?)$`)

// setAssetCacheHeaders sets cache headers for static assets.
// Hashed assets get long-lived immutable caching; unhashed assets get no-cache.
func setAssetCacheHeaders(w http.ResponseWriter, path string) {
	if hashedAssetPattern.MatchString(path) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' wss: ws:; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
