package main

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"go.icco.me/reportd/pkg/auth"
)

// builtFrontend stands in for web/dist after `pnpm --dir web build`.
var builtFrontend = fstest.MapFS{
	"index.html":              {Data: []byte(`<!doctype html><title>ReportD</title><script>document.documentElement.classList.add('dark')</script><div id="root"></div><script type="module" src="/assets/index-abc123.js"></script>`)},
	"assets/index-abc123.js":  {Data: []byte(`console.log("app")`)},
	"assets/index-def456.css": {Data: []byte(`body{}`)},
	".vite/manifest.json":     {Data: []byte(`{"index.html":{"file":"assets/index-abc123.js","css":["assets/index-def456.css"]}}`)},
}

// Tests run against a built front end unless they swap it themselves.
func init() { frontendFS = builtFrontend }

func useFrontend(t *testing.T, dist fs.FS) {
	t.Helper()
	old := frontendFS
	frontendFS = dist
	t.Cleanup(func() { frontendFS = old })
}

func TestFrontendShellAndAssets(t *testing.T) {
	h, _, _, _ := newProjectTestRouter(t, "blog")

	for _, path := range []string{"/", "/view/blog"} {
		rec := request(h, http.MethodGet, path, "", "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("GET %s = %d %q, want the shell", path, rec.Code, rec.Body.String())
		}
		// The shell names hashed assets and carries a CSP nonce, so a cached
		// copy would outlive a deploy and replay the nonce.
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", path, cc)
		}
	}
	if rec := request(h, http.MethodGet, "/view/nope", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET /view/nope = %d, want 404 for an unknown project", rec.Code)
	}

	rec := request(h, http.MethodGet, "/assets/index-abc123.js", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console.log") {
		t.Errorf("GET asset = %d %q", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("asset Cache-Control = %q, want immutable", cc)
	}
	for _, path := range []string{"/assets/missing.js", "/assets/"} {
		if rec := request(h, http.MethodGet, path, "", ""); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

// A checkout whose front end was never built still serves ingestion and the
// APIs; the pages say what is missing instead of rendering blank.
func TestFrontendNotBuilt(t *testing.T) {
	useFrontend(t, fstest.MapFS{".gitkeep": {}})
	h, _, _, _ := newProjectTestRouter(t, "blog")

	rec := request(h, http.MethodGet, "/", "", "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "pnpm --dir web build") {
		t.Errorf("GET / = %d %q, want 503 naming the build command", rec.Code, rec.Body.String())
	}
	if rec := request(h, http.MethodGet, "/api/overview", "", ""); rec.Code != http.StatusOK {
		t.Errorf("GET /api/overview = %d, want 200 without a built front end", rec.Code)
	}
	if rec := request(h, http.MethodPost, "/analytics/blog", "application/json", testVital); rec.Code != http.StatusNoContent {
		t.Errorf("POST /analytics/blog = %d, want 204 without a built front end", rec.Code)
	}
}

// The sign-in page is rendered by the server and borrows the compiled
// stylesheet; assets are public so it can load before anyone is signed in.
func TestLoginPageUsesCompiledStylesheet(t *testing.T) {
	h := newAuthedTestRouter(t)
	body := request(h, http.MethodGet, auth.LoginPath, "", "").Body.String()
	if !strings.Contains(body, `<link rel="stylesheet" href="/assets/index-def456.css">`) {
		t.Errorf("login page does not link the compiled stylesheet: %s", body)
	}
	if rec := request(h, http.MethodGet, "/assets/index-def456.css", "", ""); rec.Code != http.StatusOK {
		t.Errorf("stylesheet for an anonymous visitor = %d, want 200", rec.Code)
	}

	useFrontend(t, fstest.MapFS{".gitkeep": {}})
	h = newAuthedTestRouter(t)
	body = request(h, http.MethodGet, auth.LoginPath, "", "").Body.String()
	if strings.Contains(body, "stylesheet") || !strings.Contains(body, "使用 GitHub 登录") {
		t.Errorf("unbuilt login page should work without a stylesheet: %s", body)
	}
}

var (
	cspNonce  = regexp.MustCompile(`script-src 'self' 'nonce-([A-Za-z0-9+/=]+)';`)
	scriptTag = regexp.MustCompile(`<script([^>]*)>`)
	scriptSrc = regexp.MustCompile(`\ssrc="(/[^/"][^"]*)"`)
)

// checkScriptsAllowed fails for any script tag in the page that the response's
// Content-Security-Policy would block: inline scripts need the request's
// nonce, the rest must come from this origin.
func checkScriptsAllowed(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	policy := rec.Header().Get("Content-Security-Policy")
	m := cspNonce.FindStringSubmatch(policy)
	if m == nil {
		t.Fatalf("Content-Security-Policy = %q, want a script-src with a nonce", policy)
	}
	// html/template escapes "+" in attribute values.
	body := strings.ReplaceAll(rec.Body.String(), "&#43;", "+")
	tags := scriptTag.FindAllStringSubmatch(body, -1)
	if len(tags) == 0 {
		t.Fatalf("no script tags in %q", body)
	}
	for _, tag := range tags {
		if strings.Contains(tag[1], ` nonce="`+m[1]+`"`) || scriptSrc.MatchString(tag[1]) {
			continue
		}
		t.Errorf("script %q is not allowed by %q", tag[0], policy)
	}
}

func TestContentSecurityPolicy(t *testing.T) {
	h, _, _, _ := newProjectTestRouter(t, "blog")

	var nonces []string
	for _, path := range []string{"/", "/view/blog"} {
		rec := request(h, http.MethodGet, path, "", "")
		checkScriptsAllowed(t, rec)
		policy := rec.Header().Get("Content-Security-Policy")
		// The dashboard's forms post back to the server.
		if !strings.Contains(policy, "form-action 'self';") {
			t.Errorf("GET %s policy = %q, want form-action 'self'", path, policy)
		}
		nonces = append(nonces, cspNonce.FindStringSubmatch(policy)[1])
	}
	if nonces[0] == nonces[1] {
		t.Errorf("nonce %q was reused across requests", nonces[0])
	}
}

// The sign-in form posts here and is then redirected to GitHub, which
// browsers also check against form-action.
func TestContentSecurityPolicyOnLoginPage(t *testing.T) {
	h := newAuthedTestRouter(t)

	rec := request(h, http.MethodGet, auth.LoginPath, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", auth.LoginPath, rec.Code)
	}
	checkScriptsAllowed(t, rec)
	policy := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "form-action 'self' https://github.com;") {
		t.Errorf("policy = %q, want form-action to allow the redirect to GitHub", policy)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}
