// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	testAppleID  = "ABCDE12345.io.zyno.sp2p"
	testClipID   = "ABCDE12345.io.zyno.sp2p.Clip"
	testAndroid  = "io.zyno.sp2p"
	testCertFP   = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	testCertFP2  = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	aasaPath     = "/.well-known/apple-app-site-association"
	assetlinksPt = "/.well-known/assetlinks.json"
)

func appLinksServer(t *testing.T, cfg AppLinksConfig) *httptest.Server {
	t.Helper()
	srv, err := New(Config{Addr: ":0", AppLinks: cfg})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.sessions.Stop()
		ts.Close()
	})
	return ts
}

func noRedirectGet(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestWellKnown_EmptyConfigIs404(t *testing.T) {
	ts := appLinksServer(t, AppLinksConfig{})
	for _, p := range []string{aasaPath, assetlinksPt} {
		resp, _ := noRedirectGet(t, ts.URL+p)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", p, resp.StatusCode)
		}
	}
}

func TestWellKnown_AssetLinksNeedsPackageAndFingerprint(t *testing.T) {
	// Fingerprint without a package is a startup error; a package alone serves 404.
	if _, err := New(Config{Addr: ":0", AppLinks: AppLinksConfig{AndroidCertSHA256: []string{testCertFP}}}); err == nil {
		t.Fatal("expected error for fingerprint without package")
	}
	ts := appLinksServer(t, AppLinksConfig{AndroidPackage: testAndroid})
	resp, _ := noRedirectGet(t, ts.URL+assetlinksPt)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("got %d, want 404", resp.StatusCode)
	}
}

func TestWellKnown_AASA(t *testing.T) {
	ts := appLinksServer(t, AppLinksConfig{AppleAppIDs: []string{testAppleID, " "}, AppleAppClipIDs: []string{testClipID}})
	resp, body := noRedirectGet(t, ts.URL+aasaPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Errorf("cache control %q", cc)
	}
	var doc struct {
		Applinks struct {
			Details []struct {
				AppIDs     []string            `json:"appIDs"`
				Components []map[string]string `json:"components"`
			} `json:"details"`
		} `json:"applinks"`
		Appclips struct {
			Apps []string `json:"apps"`
		} `json:"appclips"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	d := doc.Applinks.Details
	if len(d) != 1 || len(d[0].AppIDs) != 1 || d[0].AppIDs[0] != testAppleID {
		t.Fatalf("details: %s", body)
	}
	if len(d[0].Components) != 1 || d[0].Components[0]["/"] != "/r" {
		t.Fatalf("components: %s", body)
	}
	if len(doc.Appclips.Apps) != 1 || doc.Appclips.Apps[0] != testClipID {
		t.Fatalf("appclips: %s", body)
	}
}

func TestWellKnown_AASAWithoutClips(t *testing.T) {
	ts := appLinksServer(t, AppLinksConfig{AppleAppIDs: []string{testAppleID}})
	_, body := noRedirectGet(t, ts.URL+aasaPath)
	if strings.Contains(string(body), "appclips") {
		t.Fatalf("unexpected appclips: %s", body)
	}
}

func TestWellKnown_AssetLinks(t *testing.T) {
	ts := appLinksServer(t, AppLinksConfig{AndroidPackage: testAndroid, AndroidCertSHA256: []string{testCertFP, testCertFP2}})
	resp, body := noRedirectGet(t, ts.URL+assetlinksPt)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Errorf("cache control %q", cc)
	}
	var doc []struct {
		Relation []string `json:"relation"`
		Target   struct {
			Namespace string   `json:"namespace"`
			Package   string   `json:"package_name"`
			Certs     []string `json:"sha256_cert_fingerprints"`
		} `json:"target"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != 1 || doc[0].Relation[0] != "delegate_permission/common.handle_all_urls" ||
		doc[0].Target.Namespace != "android_app" || doc[0].Target.Package != testAndroid ||
		len(doc[0].Target.Certs) != 2 || doc[0].Target.Certs[0] != testCertFP {
		t.Fatalf("unexpected document: %s", body)
	}
}

func TestWellKnown_HeadAndPost(t *testing.T) {
	ts := appLinksServer(t, AppLinksConfig{AppleAppIDs: []string{testAppleID}})
	resp, err := http.Head(ts.URL + aasaPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD: %d", resp.StatusCode)
	}
	resp, err = http.Post(ts.URL+aasaPath, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}

func TestAppLinksValidation(t *testing.T) {
	bad := map[string]AppLinksConfig{
		"fingerprint lowercase":  {AndroidPackage: testAndroid, AndroidCertSHA256: []string{strings.ToLower(testCertFP)}},
		"fingerprint too short":  {AndroidPackage: testAndroid, AndroidCertSHA256: []string{"AA:BB"}},
		"fingerprint no colons":  {AndroidPackage: testAndroid, AndroidCertSHA256: []string{strings.ReplaceAll(testCertFP, ":", "")}},
		"fingerprint 33 bytes":   {AndroidPackage: testAndroid, AndroidCertSHA256: []string{testCertFP + ":00"}},
		"fingerprint second bad": {AndroidPackage: testAndroid, AndroidCertSHA256: []string{testCertFP, "ZZ"}},
		"bad package":            {AndroidPackage: "nodots"},
		"listing, no package":    {AndroidListed: true},
		"bad apple id":           {AppleAppIDs: []string{"io.zyno.sp2p"}},
		"apple id short team":    {AppleAppIDs: []string{"ABC.io.zyno.sp2p"}},
		"clip without app":       {AppleAppClipIDs: []string{testClipID}},
		"bad clip id":            {AppleAppIDs: []string{testAppleID}, AppleAppClipIDs: []string{"clip"}},
		"non-numeric store id":   {AppleAppStoreID: "12ab"},
		"store id with quote":    {AppleAppStoreID: `1"><script>`},
	}
	for name, cfg := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := New(Config{Addr: ":0", AppLinks: cfg}); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	good := AppLinksConfig{
		AppleAppIDs: []string{testAppleID}, AppleAppClipIDs: []string{testClipID}, AppleAppStoreID: "1234567890",
		AndroidPackage: testAndroid, AndroidCertSHA256: []string{testCertFP, testCertFP2},
	}
	srv, err := New(Config{Addr: ":0", AppLinks: good})
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	srv.sessions.Stop()
}

func TestWebHandlerSmartBanner(t *testing.T) {
	const page = `<head><!--SP2P_APPLE_BANNER--></head><body data-a="{{SP2P_APPLE_APP_STORE_ID}}" data-p="{{SP2P_ANDROID_PACKAGE}}">`

	h := NewWebHandler(nil, "", "", "")
	if got := string(h.injectHTMLPlaceholders([]byte(page))); strings.Contains(got, "apple-itunes-app") || strings.Contains(got, "SP2P_") {
		t.Fatalf("banner must be absent when unset: %s", got)
	}

	// A package alone (App Links for test builds) must not advertise the app.
	h.SetAppLinks(AppLinksConfig{AndroidPackage: testAndroid, AndroidCertSHA256: []string{testCertFP}})
	if got := string(h.injectHTMLPlaceholders([]byte(page))); strings.Contains(got, testAndroid) {
		t.Fatalf("unlisted app shown on the page: %s", got)
	}

	h.SetAppLinks(AppLinksConfig{AppleAppStoreID: "1234567890", AndroidPackage: testAndroid, AndroidListed: true})
	got := string(h.injectHTMLPlaceholders([]byte(page)))
	if !strings.Contains(got, `<meta name="apple-itunes-app" content="app-id=1234567890">`) {
		t.Fatalf("missing banner: %s", got)
	}
	if strings.Contains(got, "app-argument") {
		t.Fatalf("banner must not carry an app-argument: %s", got)
	}
	if !strings.Contains(got, `data-a="1234567890"`) || !strings.Contains(got, `data-p="`+testAndroid+`"`) {
		t.Fatalf("missing store data attributes: %s", got)
	}
}

// Link unfurlers fetch /r without the fragment; the served page must never
// carry a transfer code (session ID + seed), only static markup.
func TestReceivePageNeverContainsCode(t *testing.T) {
	src, err := os.ReadFile("../../web/receive.html")
	if err != nil {
		t.Fatalf("web/receive.html must exist: %v", err)
	}
	h := NewWebHandler(nil, "1.2.3", "2025-01-01T00:00:00Z", "https://sp2p.example")
	h.useFS(fstest.MapFS{"receive.html": {Data: src}})
	if h.distFS == nil {
		t.Fatal("handler is not serving the real page")
	}
	h.SetAppLinks(AppLinksConfig{AppleAppStoreID: "1234567890", AndroidPackage: testAndroid})
	h.SetDesktopReleases(func(string) string { return "1.0.0" })

	const code = "abc23xyz-3kTMd92mB1x0Qw7RZeYh5A"
	rec := httptest.NewRecorder()
	h.ServeReceivePage(rec, httptest.NewRequest("GET", "/r?c="+code, nil))
	out := rec.Body.String()

	if !strings.Contains(out, `data-page="receive"`) || !strings.Contains(out, `content="app-id=1234567890"`) {
		t.Fatal("not the real, injected receive page")
	}
	if strings.Contains(out, "{{SP2P_") || strings.Contains(out, "<!--SP2P_") {
		t.Fatal("unreplaced placeholder")
	}
	if strings.Contains(out, code) || strings.Contains(out, "3kTMd92m") {
		t.Fatal("query reflected")
	}
	if regexp.MustCompile(`\b[2-9a-hj-km-np-z]{8}-[A-Za-z0-9_-]{20,}`).MatchString(out) {
		t.Fatal("page contains something shaped like a transfer code")
	}
	for _, bad := range []string{"sp2p://", "intent://", "?c=", "location.hash"} {
		if strings.Contains(out, bad) {
			t.Errorf("served /r contains %q", bad)
		}
	}
}

func TestWebHandlerDesktopAssets(t *testing.T) {
	const page = `a="{{SP2P_DESKTOP_ASSET_DARWIN}}" b="{{SP2P_DESKTOP_ASSET_WINDOWS}}"`
	h := NewWebHandler(nil, "", "", "")

	if got := string(h.injectHTMLPlaceholders([]byte(page))); got != `a="" b=""` {
		t.Fatalf("no resolver: %s", got)
	}
	h.SetDesktopReleases(func(string) string { return "" })
	if got := string(h.injectHTMLPlaceholders([]byte(page))); got != `a="" b=""` {
		t.Fatalf("no release: %s", got)
	}
	h.SetDesktopReleases(func(os string) string {
		if os == "darwin" {
			return "1.0.0"
		}
		return ""
	})
	if got := string(h.injectHTMLPlaceholders([]byte(page))); got != `a="sp2p-desktop_darwin_universal.dmg" b=""` {
		t.Fatalf("darwin only: %s", got)
	}
	h.SetDesktopReleases(func(string) string { return "1.0.0" })
	if got := string(h.injectHTMLPlaceholders([]byte(page))); got != `a="sp2p-desktop_darwin_universal.dmg" b="sp2p-desktop_windows_amd64.exe"` {
		t.Fatalf("both: %s", got)
	}
}
