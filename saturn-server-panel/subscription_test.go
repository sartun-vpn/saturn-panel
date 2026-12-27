package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	testShareOrigin    = "https://panel.example.com"
	testShareInbound   = "aaaaaaaaaaaaaaaaaaaaaaaa"
	testShareInbound2  = "bbbbbbbbbbbbbbbbbbbbbbbb"
	testShareLogin     = "vpn-0123456789abcdef"
	testShareLogin2    = "vpn-fedcba9876543210"
	testSharePassword  = "abababababababababababababababababababababababab"
	testSharePass2     = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	testShareAPIToken  = "st_1111111111111111111111111111111111111111111111111111111111111111"
	testShareReadToken = "st_2222222222222222222222222222222222222222222222222222222222222222"
)

var testShareURLPattern = regexp.MustCompile(`^https://panel\.example\.com/s/sst_[A-Za-z0-9_-]{43}$`)

func newFakeShareEndpoint(t *testing.T, host string) *endpoint {
	t.Helper()
	root := t.TempDir()
	if err := certificate(host, root); err != nil {
		t.Fatal(err)
	}
	// A non-nil cmd with an open done channel makes running() report true without
	// launching a real Saturn Endpoint process.
	return &endpoint{root: root, cmd: &exec.Cmd{}, done: make(chan struct{})}
}

func newShareTestPanel(t *testing.T) (*panel, *endpoint) {
	t.Helper()
	p := &panel{
		dir:       t.TempDir(),
		binary:    "saturn-server",
		endpoints: map[string]*endpoint{},
		sessions:  map[string]session{},
		attempts:  map[string]attempt{},
		data: state{
			Login:     "admin",
			Salt:      []byte("0123456789abcdef"),
			Hash:      make([]byte, 32),
			PublicURL: testShareOrigin,
			Tokens: []apiToken{
				{ID: "write-token", Name: "write", Digest: sha256.Sum256([]byte(testShareAPIToken)), WriteClients: true},
				{ID: "read-token", Name: "read", Digest: sha256.Sum256([]byte(testShareReadToken))},
			},
			Inbounds: []inbound{
				{
					ID: testShareInbound, Name: "Lab", Bind: "127.0.0.1", Host: "vpn.example.com", Port: 8443, Enabled: true,
					Clients: []client{{Name: "Laptop", Login: testShareLogin, Password: testSharePassword, Enabled: true}},
				},
				{
					ID: testShareInbound2, Name: "Second", Bind: "127.0.0.1", Host: "vpn2.example.com", Port: 9443, Enabled: true,
					Clients: []client{{Name: "Phone", Login: testShareLogin2, Password: testSharePass2, Enabled: true}},
				},
			},
		},
	}
	e := newFakeShareEndpoint(t, "vpn.example.com")
	e2 := newFakeShareEndpoint(t, "vpn2.example.com")
	p.endpoints[testShareInbound] = e
	p.endpoints[testShareInbound2] = e2
	return p, e
}

func shareSessionCookie(p *panel) (*http.Cookie, string) {
	const sid = "share-test-session"
	const csrf = "share-test-csrf"
	p.sessions[sid] = session{until: time.Now().Add(time.Hour), csrf: csrf}
	return &http.Cookie{Name: "saturn_session", Value: sid}, csrf
}

func shareForm(t *testing.T, h http.Handler, cookie *http.Cookie, method, path string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(values.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func shareAPI(t *testing.T, h http.Handler, method, path, secret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func shareGET(t *testing.T, h http.Handler, path, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func shareHead(t *testing.T, h http.Handler, path, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodHead, path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func shareAPIPath(inboundID, login, suffix string) string {
	return "/api/v1/inbounds/" + inboundID + "/clients/" + login + "/" + suffix
}

func issueShareAPI(t *testing.T, h http.Handler, inboundID, login string) string {
	t.Helper()
	rec := shareAPI(t, h, http.MethodPost, shareAPIPath(inboundID, login, "share-link"), testShareAPIToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("issue share link: %d %s", rec.Code, rec.Body.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	return payload["url"]
}

func shareTokenFromURL(t *testing.T, shareURL string) string {
	t.Helper()
	prefix := testShareOrigin + "/s/"
	if !strings.HasPrefix(shareURL, prefix) {
		t.Fatalf("unexpected share URL %q", shareURL)
	}
	token := strings.TrimPrefix(shareURL, prefix)
	if !validShareToken(token) {
		t.Fatalf("invalid share token %q", token)
	}
	return token
}

func saveShareState(t *testing.T, p *panel) {
	t.Helper()
	if err := atomicWrite(p.dir, p.data); err != nil {
		t.Fatal(err)
	}
}

func TestShareLinkIssueJSONAndInvite(t *testing.T) {
	p, e := newShareTestPanel(t)
	h := p.handler()

	shareURL := issueShareAPI(t, h, testShareInbound, testShareLogin)
	if !testShareURLPattern.MatchString(shareURL) {
		t.Fatalf("unexpected share URL: %q", shareURL)
	}
	token := shareTokenFromURL(t, shareURL)
	if again := issueShareAPI(t, h, testShareInbound, testShareLogin); again != shareURL {
		t.Fatalf("repeat issue changed the link: %q vs %q", again, shareURL)
	}
	client := p.data.Inbounds[0].Clients[0]
	if client.Share == nil || client.Share.Generation != 1 || client.ShareGeneration != 1 ||
		client.Share.Digest != shareTokenDigest(token) || len(p.data.ShareSecret) != 32 {
		t.Fatalf("unexpected share state: %+v secret=%d", client.Share, len(p.data.ShareSecret))
	}
	rawState, err := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), token) || strings.Contains(string(rawState), shareURL) {
		t.Fatal("state.json stored the clear share token or URL")
	}
	if !strings.Contains(string(rawState), shareTokenDigest(token)) {
		t.Fatal("state.json is missing the token digest")
	}
	auditJSON, _ := json.Marshal(p.data.Audit)
	if strings.Contains(string(auditJSON), token) || strings.Contains(string(auditJSON), shareURL) || !strings.Contains(string(auditJSON), "inbound.client_share_issued") {
		t.Fatalf("unexpected audit content: %s", auditJSON)
	}

	jsonResponse := shareGET(t, h, "/s/"+token, "application/json")
	if jsonResponse.Code != http.StatusOK {
		t.Fatalf("JSON share returned %d: %s", jsonResponse.Code, jsonResponse.Body.String())
	}
	for header, expected := range map[string]string{
		"Content-Type":           "application/json; charset=utf-8",
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
		"X-Robots-Tag":           "noindex, nofollow",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := jsonResponse.Header().Get(header); got != expected {
			t.Fatalf("%s = %q, want %q", header, got, expected)
		}
	}
	var doc shareSubscription
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	if raw, ok := fields["dns"]; !ok || string(raw) != "null" {
		t.Fatalf("dns field = %s (present=%v), want null", raw, ok)
	}
	i := p.data.Inbounds[0]
	c := i.Clients[0]
	pin, err := leafCertPinHex(e.root)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey := hex.EncodeToString(deviceSeedBytes(c))
	if doc.Version != 1 || doc.Name != "Laptop" || len(doc.Addresses) != 1 || doc.Addresses[0] != "vpn.example.com:8443" ||
		doc.SNI != "vpn.example.com" || doc.PinSHA256 != pin || doc.DeviceKey != deviceKey ||
		doc.Transport != "auto" || !doc.Stealth || !doc.Padding || !doc.HasIPv6 || doc.DNS != nil {
		t.Fatalf("unexpected subscription document: %+v", doc)
	}
	if len(doc.PinSHA256) != 64 || len(doc.DeviceKey) != 64 || strings.ToLower(doc.PinSHA256) != doc.PinSHA256 ||
		strings.ToLower(doc.DeviceKey) != doc.DeviceKey {
		t.Fatalf("pin/device key are not 64 lowercase hex characters: %+v", doc)
	}
	directLink, err := e.link(context.Background(), "", i, c)
	if err != nil {
		t.Fatal(err)
	}
	rawQuery := strings.TrimPrefix(directLink, "saturn://v1?")
	rawQuery, _, _ = strings.Cut(rawQuery, "#")
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Addresses[0] != query.Get("addr") || doc.SNI != query.Get("sni") ||
		doc.PinSHA256 != query.Get("pin") || doc.DeviceKey != query.Get("key") {
		t.Fatalf("subscription document diverges from direct link: doc=%+v link=%s", doc, directLink)
	}
	if response := shareGET(t, h, "/s/"+token, ""); response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("default Accept did not return JSON: %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if response := shareGET(t, h, "/s/"+token, "application/json, text/html"); response.Code != http.StatusOK ||
		response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatal("Accept containing application/json must prefer JSON")
	}

	headJSON := shareHead(t, h, "/s/"+token, "application/json")
	if headJSON.Code != http.StatusOK || headJSON.Body.Len() != 0 || headJSON.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("HEAD JSON: %d type=%q body=%d", headJSON.Code, headJSON.Header().Get("Content-Type"), headJSON.Body.Len())
	}

	htmlResponse := shareGET(t, h, "/s/"+token, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if htmlResponse.Code != http.StatusOK || htmlResponse.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("HTML share returned %d: %s", htmlResponse.Code, htmlResponse.Header().Get("Content-Type"))
	}
	for header, expected := range map[string]string{
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
		"X-Robots-Tag":           "noindex, nofollow",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := htmlResponse.Header().Get(header); got != expected {
			t.Fatalf("HTML %s = %q, want %q", header, got, expected)
		}
	}
	htmlBody := htmlResponse.Body.String()
	deepLink := shareDeepLink(shareURL, "Laptop")
	for _, want := range []string{"Laptop", "vpn.example.com:8443", "Open in Saturn", shareURL, `href="/web/invite.css"`, `src="/web/invite.js"`} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("invite HTML is missing %q", want)
		}
	}
	if !strings.Contains(htmlBody, "saturn://v1?sub="+url.QueryEscape(shareURL)+"#Laptop") || !strings.Contains(htmlBody, deepLink) {
		t.Fatalf("invite HTML is missing the deep link: %s", htmlBody)
	}
	for _, forbidden := range []string{"<script>", "onclick=", "style="} {
		if strings.Contains(htmlBody, forbidden) {
			t.Fatalf("invite HTML contains inline content %q", forbidden)
		}
	}
	headHTML := shareHead(t, h, "/s/"+token, "text/html")
	if headHTML.Code != http.StatusOK || headHTML.Body.Len() != 0 || headHTML.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("HEAD HTML: %d type=%q body=%d", headHTML.Code, headHTML.Header().Get("Content-Type"), headHTML.Body.Len())
	}

	// Client names render HTML-escaped on the invitation page.
	p.data.Inbounds[0].Clients[0].Name = "Desk <1>"
	escaped := shareGET(t, h, "/s/"+token, "text/html")
	if escaped.Code != http.StatusOK || !strings.Contains(escaped.Body.String(), "Desk &lt;1&gt;") || strings.Contains(escaped.Body.String(), "Desk <1>") {
		t.Fatalf("invite page did not escape the client name: %d %s", escaped.Code, escaped.Body.String())
	}
	p.data.Inbounds[0].Clients[0].Name = "Laptop"

	for _, asset := range []string{"/web/invite.css", "/web/invite.js"} {
		rec := shareGET(t, h, asset, "*/*")
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 || rec.Header().Get("Cache-Control") != "public, max-age=3600" {
			t.Fatalf("static asset %s: %d len=%d cache=%q", asset, rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
		}
	}

	// Public share requests work without admin cookies and even when the admin
	// allowlist excludes the caller, while the admin UI remains blocked.
	req := httptest.NewRequest(http.MethodGet, "/s/"+token, nil)
	req.Header.Set("Accept", "application/json")
	req.RemoteAddr = "192.0.2.25:1234"
	p.data.AdminNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	publicRec := httptest.NewRecorder()
	h.ServeHTTP(publicRec, req)
	if publicRec.Code != http.StatusOK {
		t.Fatalf("public share link was blocked by the admin allowlist: %d", publicRec.Code)
	}
	adminRec := shareGET(t, h, "/settings", "")
	if adminRec.Code != http.StatusForbidden {
		t.Fatalf("admin allowlist no longer protects settings: %d", adminRec.Code)
	}
	p.data.AdminNetworks = nil
}

func TestShareLinkErrorsAndAccessControl(t *testing.T) {
	p, _ := newShareTestPanel(t)
	h := p.handler()
	cookie, csrf := shareSessionCookie(p)
	shareURL := issueShareAPI(t, h, testShareInbound, testShareLogin)
	token := shareTokenFromURL(t, shareURL)

	for _, path := range []string{"/s", "/s/", "/s/not-a-token", "/s/sst_short", "/s/sst_" + strings.Repeat("A", 42), "/s/" + token + "/extra", "/s/sst_" + strings.Repeat("-", 43)} {
		rec := shareGET(t, h, path, "application/json")
		if rec.Code != http.StatusNotFound || rec.Header().Get("X-Robots-Tag") != "noindex, nofollow" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: code=%d headers=%v", path, rec.Code, rec.Header())
		}
		head := shareHead(t, h, path, "application/json")
		if head.Code != http.StatusNotFound || head.Body.Len() != 0 {
			t.Fatalf("HEAD %s: code=%d body=%d", path, head.Code, head.Body.Len())
		}
	}
	if rec := shareAPI(t, h, http.MethodPost, "/s/"+token, ""); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST share path: %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	path := shareAPIPath(testShareInbound, testShareLogin, "share-link")
	if rec := shareAPI(t, h, http.MethodPost, path, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous share API returned %d", rec.Code)
	}
	if rec := shareAPI(t, h, http.MethodPost, path, testShareReadToken); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only API token issued a share link: %d", rec.Code)
	}
	if rec := shareAPI(t, h, http.MethodDelete, path, testShareReadToken); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only API token revoked a share link: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin cookie authorized the API: %d", rec.Code)
	}
	if rec := shareAPI(t, h, http.MethodPost, shareAPIPath(testShareInbound, "vpn-0000000000000000", "share-link"), testShareAPIToken); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown client lookup returned %d", rec.Code)
	}
	if rec := shareAPI(t, h, http.MethodPost, shareAPIPath("aaaaaaaaaaaaaaaaaaaaaaab", testShareLogin, "share-link"), testShareAPIToken); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown inbound lookup returned %d", rec.Code)
	}
	if rec := shareAPI(t, h, http.MethodGet, path, testShareAPIToken); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST, DELETE" {
		t.Fatalf("GET share-link: %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	// UI mutations require a session, CSRF token and same-origin POST.
	if rec := shareForm(t, h, cookie, http.MethodPost, "/clients/share-link", url.Values{"id": {testShareInbound}, "client": {testShareLogin}}); rec.Code != http.StatusForbidden {
		t.Fatalf("share UI without CSRF returned %d", rec.Code)
	}
	form := url.Values{"csrf": {csrf}, "id": {testShareInbound}, "client": {testShareLogin}}
	if rec := shareForm(t, h, nil, http.MethodPost, "/clients/share-link", form); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous share UI returned %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	cross := httptest.NewRequest(http.MethodPost, "/clients/share-link", strings.NewReader(form.Encode()))
	cross.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cross.Header.Set("Origin", "https://other.example")
	cross.AddCookie(cookie)
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, cross)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin share mutation returned %d", crossRec.Code)
	}
	if rec := shareForm(t, h, cookie, http.MethodPost, "/clients/share-link", form); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), shareURL) {
		t.Fatalf("share UI did not display the link: %d %s", rec.Code, rec.Body.String())
	}
	if rec := shareForm(t, h, cookie, http.MethodPost, "/clients/share-link/revoke", form); rec.Code != http.StatusSeeOther ||
		rec.Header().Get("Location") != "/inbounds#"+testShareInbound {
		t.Fatalf("revoke UI returned %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusNotFound {
		t.Fatalf("token still works after UI revoke: %d", rec.Code)
	}

	// Settings mutations require the same protections.
	urlForm := url.Values{"csrf": {csrf}, "public_url": {"https://new.example.com"}}
	if rec := shareForm(t, h, cookie, http.MethodPost, "/settings/public-url", url.Values{"public_url": {"https://new.example.com"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("settings POST without CSRF returned %d", rec.Code)
	}
	if rec := shareForm(t, h, nil, http.MethodPost, "/settings/public-url", urlForm); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous settings POST returned %d", rec.Code)
	}
	crossSettings := httptest.NewRequest(http.MethodPost, "/settings/public-url", strings.NewReader(urlForm.Encode()))
	crossSettings.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossSettings.Header.Set("Origin", "https://evil.example")
	crossSettings.AddCookie(cookie)
	crossSettingsRec := httptest.NewRecorder()
	h.ServeHTTP(crossSettingsRec, crossSettings)
	if crossSettingsRec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin settings POST returned %d", crossSettingsRec.Code)
	}
}

func TestShareLinkLifecycle(t *testing.T) {
	p, _ := newShareTestPanel(t)
	h := p.handler()
	cookie, csrf := shareSessionCookie(p)
	shareURL := issueShareAPI(t, h, testShareInbound, testShareLogin)
	token := shareTokenFromURL(t, shareURL)

	// Unrelated clients can be revoked idempotently.
	if rec := shareAPI(t, h, http.MethodDelete, shareAPIPath(testShareInbound2, testShareLogin2, "share-link"), testShareAPIToken); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("revoke of client without a link returned %d", rec.Code)
	}

	readDoc := func(t *testing.T) shareSubscription {
		t.Helper()
		rec := shareGET(t, h, "/s/"+token, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("share document returned %d: %s", rec.Code, rec.Body.String())
		}
		var doc shareSubscription
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	before := readDoc(t)
	// Rotating the password changes the device key but keeps the token.
	p.data.Inbounds[0].Clients[0].Password = strings.Repeat("ef", 24)
	saveShareState(t, p)
	after := readDoc(t)
	if after.DeviceKey == before.DeviceKey || len(after.DeviceKey) != 64 {
		t.Fatalf("rotation did not change the device key: before=%s after=%s", before.DeviceKey, after.DeviceKey)
	}
	if again := issueShareAPI(t, h, testShareInbound, testShareLogin); again != shareURL {
		t.Fatalf("rotation changed the share link: %q vs %q", again, shareURL)
	}

	// Disabled and expired clients receive 403; re-enabling restores access.
	for name, mutate := range map[string]func(*client){
		"disabled": func(c *client) { c.Enabled = false },
		"expired":  func(c *client) { c.ExpiresAt = time.Now().Add(-time.Hour) },
	} {
		saved := p.data.Inbounds[0].Clients[0]
		mutate(&p.data.Inbounds[0].Clients[0])
		saveShareState(t, p)
		rec := shareGET(t, h, "/s/"+token, "application/json")
		if rec.Code != http.StatusForbidden || rec.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
			t.Fatalf("%s client returned %d", name, rec.Code)
		}
		if html := shareGET(t, h, "/s/"+token, "text/html"); html.Code != http.StatusForbidden {
			t.Fatalf("%s client HTML returned %d", name, html.Code)
		}
		if api := shareAPI(t, h, http.MethodPost, shareAPIPath(testShareInbound, testShareLogin, "share-link"), testShareAPIToken); api.Code != http.StatusConflict {
			t.Fatalf("%s client share API returned %d", name, api.Code)
		}
		p.data.Inbounds[0].Clients[0] = saved
		saveShareState(t, p)
		if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusOK {
			t.Fatalf("re-enabled client returned %d", rec.Code)
		}
	}

	// Over-quota and disabled Inbounds are rejected; a stopped Endpoint gets 409.
	saved := p.data.Inbounds[0]
	p.data.Inbounds[0].Clients[0].QuotaBytes = 10
	p.usage = map[string]map[string]traffic{testShareInbound: {testShareLogin: {Inbound: 20}}}
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusForbidden {
		t.Fatalf("over-quota client returned %d", rec.Code)
	}
	p.data.Inbounds[0] = saved
	p.usage = nil
	p.data.Inbounds[0].Enabled = false
	saveShareState(t, p)
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusForbidden {
		t.Fatalf("disabled Inbound returned %d", rec.Code)
	}
	p.data.Inbounds[0].Enabled = true
	saveShareState(t, p)
	savedEndpoint := p.endpoints[testShareInbound]
	p.endpoints[testShareInbound] = &endpoint{}
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusConflict {
		t.Fatalf("stopped Endpoint returned %d", rec.Code)
	}
	p.endpoints[testShareInbound] = savedEndpoint

	// Revoke permanently invalidates the old token; the next issue is new.
	if rec := shareAPI(t, h, http.MethodDelete, shareAPIPath(testShareInbound, testShareLogin, "share-link"), testShareAPIToken); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("revoke share link returned %d %s", rec.Code, rec.Body.String())
	}
	if p.data.Inbounds[0].Clients[0].Share != nil || p.data.Inbounds[0].Clients[0].ShareGeneration != 1 {
		t.Fatalf("unexpected state after revoke: %+v gen=%d", p.data.Inbounds[0].Clients[0].Share, p.data.Inbounds[0].Clients[0].ShareGeneration)
	}
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusNotFound {
		t.Fatalf("revoked token returned %d", rec.Code)
	}
	nextURL := issueShareAPI(t, h, testShareInbound, testShareLogin)
	nextToken := shareTokenFromURL(t, nextURL)
	if nextURL == shareURL || nextToken == token || p.data.Inbounds[0].Clients[0].ShareGeneration != 2 {
		t.Fatalf("reissue reused a revoked token: old=%q new=%q", shareURL, nextURL)
	}
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusNotFound {
		t.Fatalf("old token revived after reissue: %d", rec.Code)
	}
	if rec := shareGET(t, h, "/s/"+nextToken, "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("new token failed: %d", rec.Code)
	}
	token = nextToken

	// Deleting the client or its Inbound removes access with 404.
	p.data.Inbounds[0].Clients = nil
	saveShareState(t, p)
	if rec := shareGET(t, h, "/s/"+token, "application/json"); rec.Code != http.StatusNotFound {
		t.Fatalf("token for deleted client returned %d", rec.Code)
	}

	// Restore a client and verify PublicURL requirement and UI hint.
	p2, _ := newShareTestPanel(t)
	h2 := p2.handler()
	cookie2, csrf2 := shareSessionCookie(p2)
	if rec := shareAPI(t, h2, http.MethodPost, shareAPIPath(testShareInbound, testShareLogin, "share-link"), testShareAPIToken); rec.Code != http.StatusOK {
		t.Fatalf("baseline issue failed: %d", rec.Code)
	}
	p2.data.PublicURL = ""
	saveShareState(t, p2)
	if rec := shareAPI(t, h2, http.MethodPost, shareAPIPath(testShareInbound2, testShareLogin2, "share-link"), testShareAPIToken); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "public HTTPS URL") {
		t.Fatalf("issue without PublicURL returned %d %s", rec.Code, rec.Body.String())
	}
	// /inbounds requires a session; render with the admin cookie.
	req := httptest.NewRequest(http.MethodGet, "/inbounds", nil)
	req.AddCookie(cookie2)
	pageRec := httptest.NewRecorder()
	h2.ServeHTTP(pageRec, req)
	if pageRec.Code != http.StatusOK || !strings.Contains(pageRec.Body.String(), "Set public HTTPS URL in Settings") {
		t.Fatalf("inbounds page did not show the public URL hint: %d", pageRec.Code)
	}
	uiForm := url.Values{"csrf": {csrf2}, "id": {testShareInbound2}, "client": {testShareLogin2}}
	if rec := shareForm(t, h2, cookie2, http.MethodPost, "/clients/share-link", uiForm); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "Set public HTTPS URL in Settings") {
		t.Fatalf("share UI without PublicURL returned %d", rec.Code)
	}
	// The direct saturn:// link still works without PublicURL.
	direct := shareForm(t, h2, cookie2, http.MethodPost, "/clients/link", url.Values{"csrf": {csrf2}, "id": {testShareInbound2}, "client": {testShareLogin2}})
	if direct.Code != http.StatusOK || !strings.HasPrefix(direct.Body.String(), "saturn://v1?") {
		t.Fatalf("direct link failed without PublicURL: %d %s", direct.Code, direct.Body.String())
	}

	// Audit events record lifecycle actions without tokens or URLs.
	auditText, _ := json.Marshal(p.data.Audit)
	for _, want := range []string{"inbound.client_share_issued", "inbound.client_share_revoked", testShareLogin} {
		if !strings.Contains(string(auditText), want) {
			t.Fatalf("audit is missing %s: %s", want, auditText)
		}
	}
	for _, secret := range []string{token, shareURL, nextURL, strings.TrimPrefix(testShareAPIToken, "st_")} {
		if strings.Contains(string(auditText), secret) {
			t.Fatalf("audit leaked %q: %s", secret, auditText)
		}
	}
	_ = cookie
	_ = csrf
}

func TestPublicURLValidationAndSettings(t *testing.T) {
	valid := map[string]string{
		"https://panel.example.com":       "https://panel.example.com",
		"https://panel.example.com/":      "https://panel.example.com",
		"https://PANEL.Example.com:8443/": "https://panel.example.com:8443",
		"https://[2001:db8::1]:8443":      "https://[2001:db8::1]:8443",
		"https://vpn-1.example.com":       "https://vpn-1.example.com",
		"  https://panel.example.com  ":   "https://panel.example.com",
	}
	for input, expected := range valid {
		got, err := normalizePublicURL(input)
		if err != nil || got != expected {
			t.Fatalf("normalizePublicURL(%q) = %q, %v; want %q", input, got, err, expected)
		}
	}
	invalid := []string{
		"", "http://panel.example.com", "ftp://panel.example.com", "https://panel.example.com/path",
		"https://panel.example.com/path/", "https://panel.example.com/?x=1", "https://panel.example.com?x=1",
		"https://panel.example.com#frag", "https://user:pass@panel.example.com", "https://user@panel.example.com",
		"https://localhost", "https://localhost:8443", "https://vpn.localhost", "https://127.0.0.1",
		"https://127.1.2.3:8443", "https://[::1]", "https://0.0.0.0", "https://panel.example.com:",
		"https://panel.example.com:99999", "https://panel.example.com:abc", "https://",
		"panel.example.com", "https://panel example.com", "https://panel.example.com//",
		"https://panel.example.com/%2F", "https://-bad.example.com", "https://panel..example.com",
	}
	for _, input := range invalid {
		if got, err := normalizePublicURL(input); err == nil {
			t.Fatalf("normalizePublicURL(%q) unexpectedly succeeded: %q", input, got)
		}
	}

	p, _ := newShareTestPanel(t)
	h := p.handler()
	cookie, csrf := shareSessionCookie(p)

	// Public URL can be saved, normalized and cleared.
	rec := shareForm(t, h, cookie, http.MethodPost, "/settings/public-url", url.Values{"csrf": {csrf}, "public_url": {"https://Panel.Example.com/"}})
	if rec.Code != http.StatusSeeOther || p.data.PublicURL != "https://panel.example.com" {
		t.Fatalf("save public URL: %d %q", rec.Code, p.data.PublicURL)
	}
	auditText, _ := json.Marshal(p.data.Audit)
	if !strings.Contains(string(auditText), "settings.public_url_updated") {
		t.Fatalf("public URL update was not audited: %s", auditText)
	}
	raw, _ := os.ReadFile(filepath.Join(p.dir, "state.json"))
	if !strings.Contains(string(raw), "https://panel.example.com") {
		t.Fatal("public URL was not persisted")
	}
	rec = shareForm(t, h, cookie, http.MethodPost, "/settings/public-url", url.Values{"csrf": {csrf}, "public_url": {"http://panel.example.com"}})
	if rec.Code != http.StatusBadRequest || p.data.PublicURL != "https://panel.example.com" || !strings.Contains(rec.Body.String(), "HTTPS") {
		t.Fatalf("invalid public URL: %d %q", rec.Code, p.data.PublicURL)
	}
	rec = shareForm(t, h, cookie, http.MethodPost, "/settings/public-url", url.Values{"csrf": {csrf}, "public_url": {"https://localhost"}})
	if rec.Code != http.StatusBadRequest || p.data.PublicURL != "https://panel.example.com" {
		t.Fatalf("loopback public URL accepted: %d %q", rec.Code, p.data.PublicURL)
	}
	rec = shareForm(t, h, cookie, http.MethodPost, "/settings/public-url", url.Values{"csrf": {csrf}, "public_url": {""}})
	if rec.Code != http.StatusSeeOther || p.data.PublicURL != "" {
		t.Fatalf("clear public URL: %d %q", rec.Code, p.data.PublicURL)
	}
	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Share links") || !strings.Contains(rec.Body.String(), "public_url") {
		t.Fatalf("settings page is missing the public URL form: %d", rec.Code)
	}

	// Admin allowlist applies to the settings route.
	p.data.AdminNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	req = httptest.NewRequest(http.MethodPost, "/settings/public-url", strings.NewReader(url.Values{"csrf": {csrf}, "public_url": {"https://panel.example.com"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || p.data.PublicURL != "" {
		t.Fatalf("allowlist did not block public URL update: %d", rec.Code)
	}
}

func TestShareCopyMoveBackupCompatibility(t *testing.T) {
	original := client{Name: "Laptop", Login: testShareLogin, Password: testSharePassword, Enabled: true,
		Share: &shareLink{Digest: strings.Repeat("a", 64), Generation: 7}, ShareGeneration: 7}
	copied := cloneClientForCopy(original)
	if copied.Login == original.Login || copied.Password == original.Password || copied.Share != nil || copied.ShareGeneration != 0 {
		t.Fatalf("copy retained share identity: %+v", copied)
	}
	moved, detached := clearClientShareForMove(original)
	if !detached || moved.Share != nil || moved.ShareGeneration != 7 || original.Share == nil {
		t.Fatalf("move did not detach the share link: %+v detached=%v", moved, detached)
	}
	plain := client{Name: "Phone", Login: testShareLogin2, Password: testSharePass2, Enabled: true}
	if _, detached := clearClientShareForMove(plain); detached {
		t.Fatal("client without a share reported a detach")
	}

	p, _ := newShareTestPanel(t)
	h := p.handler()
	oldURL := issueShareAPI(t, h, testShareInbound, testShareLogin)
	oldToken := shareTokenFromURL(t, oldURL)
	// Simulate moving the client to the second Inbound: the old token must stop resolving.
	c := p.data.Inbounds[0].Clients[0]
	p.data.Inbounds[0].Clients = nil
	movedClient, _ := clearClientShareForMove(c)
	p.data.Inbounds[1].Clients = append(p.data.Inbounds[1].Clients, movedClient)
	saveShareState(t, p)
	if rec := shareGET(t, h, "/s/"+oldToken, "application/json"); rec.Code != http.StatusNotFound {
		t.Fatalf("moved client's old token returned %d", rec.Code)
	}
	newURL := issueShareAPI(t, h, testShareInbound2, testShareLogin)
	newToken := shareTokenFromURL(t, newURL)
	if newToken == oldToken {
		t.Fatal("moved client reused the old token")
	}
	rec := shareGET(t, h, "/s/"+newToken, "application/json")
	var doc shareSubscription
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil ||
		len(doc.Addresses) != 1 || doc.Addresses[0] != "vpn2.example.com:9443" || doc.SNI != "vpn2.example.com" {
		t.Fatalf("moved client's new share document: %d %+v", rec.Code, doc)
	}

	// Backups preserve the public URL and share state.
	if err := createBackup(p.dir, filepath.Join(p.dir, "share.backup")); err != nil {
		t.Fatal(err)
	}
	backup, err := readBackup(filepath.Join(p.dir, "share.backup"))
	if err != nil {
		t.Fatal(err)
	}
	if backup.State.PublicURL != testShareOrigin || len(backup.State.ShareSecret) != 32 ||
		len(backup.State.Inbounds) != 2 || backup.State.Inbounds[1].Clients[1].Share == nil ||
		backup.State.Inbounds[1].Clients[1].ShareGeneration != 2 {
		t.Fatalf("backup lost share state: %+v", backup.State)
	}

	// Legacy state without the new fields decodes safely.
	var legacy state
	legacyJSON := `{"Login":"admin","Salt":"MDEyMzQ1Njc4OWFiY2RlZg==","Hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","Inbounds":[{"ID":"aaaaaaaaaaaaaaaaaaaaaaaa","Name":"Legacy","Bind":"127.0.0.1","Host":"vpn.example.com","Port":8443,"Enabled":true,"Clients":[{"Name":"Old","Login":"vpn-0123456789abcdef","Password":"abababababababababababababababababababababababab","Enabled":true}]}]}`
	if err := json.Unmarshal([]byte(legacyJSON), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.PublicURL != "" || len(legacy.ShareSecret) != 0 || legacy.Inbounds[0].Clients[0].Share != nil ||
		!validBackupState(legacy) {
		t.Fatalf("legacy state did not decode safely: %+v", legacy)
	}
	// A client with a share is also valid backup state.
	if !validBackupState(p.data) {
		t.Fatal("state with share links failed backup validation")
	}

	// Token derivation is deterministic for equal inputs and domain-separated otherwise.
	secret := make([]byte, 32)
	first := deriveShareToken(secret, testShareInbound, testShareLogin, 1)
	if first != deriveShareToken(secret, testShareInbound, testShareLogin, 1) ||
		first == deriveShareToken(secret, testShareInbound2, testShareLogin, 1) ||
		first == deriveShareToken(secret, testShareInbound, testShareLogin2, 1) ||
		first == deriveShareToken(secret, testShareInbound, testShareLogin, 2) {
		t.Fatal("share token derivation is not deterministic or not bound to inbound, login and generation")
	}
	if _, err := hex.DecodeString(shareTokenDigest(first)); err != nil || len(shareTokenDigest(first)) != 64 {
		t.Fatal("share token digest is not hex SHA-256")
	}
}
