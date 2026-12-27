package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	shareTokenPrefix = "sst_"
	shareTokenBytes  = 32
)

var (
	shareTokenPattern = regexp.MustCompile(`^sst_[A-Za-z0-9_-]{43}$`)
	inviteTemplate    = template.Must(template.New("invite.html").ParseFS(assets, "web/invite.html"))
)

// shareLink holds only the digest of an active share token. The token itself is
// derived from the server-side subscription secret, the client identity and the
// monotonically increasing ShareGeneration, so it never needs to be stored.
type shareLink struct {
	Digest     string
	Generation uint32
}

type shareSubscription struct {
	Version   int      `json:"version"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	SNI       string   `json:"sni"`
	PinSHA256 string   `json:"pin_sha256"`
	DeviceKey string   `json:"device_key"`
	Transport string   `json:"transport"`
	Stealth   bool     `json:"stealth"`
	Padding   bool     `json:"padding"`
	HasIPv6   bool     `json:"has_ipv6"`
	DNS       []string `json:"dns"`
}

type shareInvite struct {
	Client   string
	Host     string
	ShareURL string
	DeepLink template.URL
}

type shareIssue struct {
	URL        string
	ClientName string
	Host       string
	InboundID  string
	Login      string
}

func normalizePublicURL(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return "", errors.New("Enter a public HTTPS URL, for example https://panel.example.com.")
	}
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n") {
		return "", errors.New("Enter a public HTTPS origin without spaces.")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#@") {
		return "", errors.New("Enter an HTTPS origin only, with no path, query, fragment, or credentials.")
	}
	if (u.Path != "" && u.Path != "/") || (u.RawPath != "" && u.RawPath != "/") {
		return "", errors.New("The public URL must be an origin without a path.")
	}
	host := u.Hostname()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return "", errors.New("Enter a valid public hostname.")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("Enter a valid port in the public URL.")
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return "", errors.New("The public URL cannot use a loopback or unspecified address.")
		}
	} else {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || !validHost(lower) {
			return "", errors.New("Enter a valid public hostname; loopback names are not allowed.")
		}
	}
	return "https://" + strings.ToLower(u.Host), nil
}

func shareTokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func validShareDigest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func validShareToken(token string) bool {
	return shareTokenPattern.MatchString(token)
}

func deriveShareToken(secret []byte, inboundID, login string, generation uint32) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("saturn-share-v1\x00"))
	mac.Write([]byte(inboundID))
	mac.Write([]byte{0})
	mac.Write([]byte(login))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatUint(uint64(generation), 10)))
	return shareTokenPrefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func shareDeepLink(shareURL, name string) string {
	link := "saturn://v1?sub=" + url.QueryEscape(shareURL)
	if name != "" {
		link += "#" + url.PathEscape(name)
	}
	return link
}

func (p *panel) publicShareURL(token string) string {
	return strings.TrimSuffix(p.data.PublicURL, "/") + "/s/" + token
}

func (p *panel) shareDisplayName(i inbound, c client) string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	if name := strings.TrimSpace(i.Name); name != "" {
		return name
	}
	return c.Login
}

func (p *panel) shareAvailable(i inbound, c client) bool {
	if !i.Enabled || !c.allowed(time.Now()) || p.overQuota(i.ID, c) {
		return false
	}
	e := p.endpoints[i.ID]
	return e != nil && e.running()
}

func (p *panel) findClient(id, login string) (int, int, bool) {
	for i := range p.data.Inbounds {
		if p.data.Inbounds[i].ID != id {
			continue
		}
		for j := range p.data.Inbounds[i].Clients {
			if p.data.Inbounds[i].Clients[j].Login == login {
				return i, j, true
			}
		}
	}
	return -1, -1, false
}

// lookupShare scans all active share records in constant time and returns the
// owning inbound and client. Unknown, revoked and malformed tokens do not match.
func (p *panel) lookupShare(token string) (int, int, bool) {
	sum := sha256.Sum256([]byte(token))
	inIndex, clientIndex, matched := -1, -1, 0
	for i := range p.data.Inbounds {
		for j := range p.data.Inbounds[i].Clients {
			c := &p.data.Inbounds[i].Clients[j]
			if c.Share == nil || !validShareDigest(c.Share.Digest) || c.Share.Generation == 0 || c.Share.Generation != c.ShareGeneration {
				continue
			}
			digest, err := hex.DecodeString(c.Share.Digest)
			if err != nil || len(digest) != sha256.Size {
				continue
			}
			if subtle.ConstantTimeCompare(sum[:], digest) == 1 {
				inIndex, clientIndex, matched = i, j, 1
			}
		}
	}
	return inIndex, clientIndex, matched == 1
}

func cloneInboundClients(data state, inIndex int) state {
	data.Inbounds = slices.Clone(data.Inbounds)
	data.Inbounds[inIndex].Clients = slices.Clone(data.Inbounds[inIndex].Clients)
	return data
}

func newShareSecret() ([]byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// issueShareForClient returns the existing link when one is active, otherwise
// creates a new generation. It persists the state and records an audit event
// without storing, logging or auditing the token or URL.
func (p *panel) issueShareForClient(inIndex, clientIndex int) (shareIssue, error) {
	data := cloneInboundClients(p.data, inIndex)
	changed := false
	if len(data.ShareSecret) != 32 {
		secret, err := newShareSecret()
		if err != nil {
			return shareIssue{}, err
		}
		data.ShareSecret = secret
		changed = true
	}
	i := &data.Inbounds[inIndex]
	c := &i.Clients[clientIndex]
	var token string
	if c.Share != nil && c.Share.Generation != 0 && c.Share.Generation == c.ShareGeneration && validShareDigest(c.Share.Digest) {
		candidate := deriveShareToken(data.ShareSecret, i.ID, c.Login, c.Share.Generation)
		if subtle.ConstantTimeCompare([]byte(shareTokenDigest(candidate)), []byte(c.Share.Digest)) == 1 {
			token = candidate
		}
	}
	if token == "" {
		generation := c.ShareGeneration + 1
		if generation == 0 {
			generation = 1
		}
		token = deriveShareToken(data.ShareSecret, i.ID, c.Login, generation)
		c.ShareGeneration = generation
		c.Share = &shareLink{Digest: shareTokenDigest(token), Generation: generation}
		changed = true
	}
	if changed {
		data.audit("inbound.client_share_issued", i.ID+"/"+c.Login)
		if err := atomicWrite(p.dir, data); err != nil {
			return shareIssue{}, err
		}
		p.data = data
	}
	i = &p.data.Inbounds[inIndex]
	c = &i.Clients[clientIndex]
	return shareIssue{
		URL:        p.publicShareURL(token),
		ClientName: p.shareDisplayName(*i, *c),
		Host:       i.publicAddress(),
		InboundID:  i.ID,
		Login:      c.Login,
	}, nil
}

// revokeShareForClient clears the active link while keeping ShareGeneration so
// the next issue always derives a new token that differs from all revoked ones.
func (p *panel) revokeShareForClient(inIndex, clientIndex int) (bool, error) {
	if p.data.Inbounds[inIndex].Clients[clientIndex].Share == nil {
		return false, nil
	}
	data := cloneInboundClients(p.data, inIndex)
	i := &data.Inbounds[inIndex]
	c := &i.Clients[clientIndex]
	c.Share = nil
	data.audit("inbound.client_share_revoked", i.ID+"/"+c.Login)
	if err := atomicWrite(p.dir, data); err != nil {
		return false, err
	}
	p.data = data
	return true, nil
}

func cloneClientForCopy(c client) client {
	fresh := newClient(c.Name)
	c.Login, c.Password = fresh.Login, fresh.Password
	c.Tags = slices.Clone(c.Tags)
	c.Share = nil
	c.ShareGeneration = 0
	return c
}

func clearClientShareForMove(c client) (client, bool) {
	if c.Share == nil {
		return c, false
	}
	c.Share = nil
	return c, true
}

func acceptsShareHTML(r *http.Request) bool {
	accept := strings.ToLower(strings.Join(r.Header.Values("Accept"), ","))
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

func writeShareError(w http.ResponseWriter, r *http.Request, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(message + "\n"))
	}
}

// serveShare handles public, unauthenticated GET/HEAD /s/<token> requests.
func (p *panel) serveShare(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeShareError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	prefix := "/s/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		writeShareError(w, r, http.StatusNotFound, "Not found")
		return
	}
	token := strings.TrimPrefix(r.URL.Path, prefix)
	if !validShareToken(token) {
		writeShareError(w, r, http.StatusNotFound, "Not found")
		return
	}
	inIndex, clientIndex, ok := p.lookupShare(token)
	if !ok {
		writeShareError(w, r, http.StatusNotFound, "Not found")
		return
	}
	i := p.data.Inbounds[inIndex]
	c := i.Clients[clientIndex]
	if !i.Enabled || !c.allowed(time.Now()) || p.overQuota(i.ID, c) {
		writeShareError(w, r, http.StatusForbidden, "Connection unavailable")
		return
	}
	e := p.endpoints[i.ID]
	if e == nil || !e.running() {
		writeShareError(w, r, http.StatusConflict, "Connection unavailable")
		return
	}
	if p.data.PublicURL == "" {
		writeShareError(w, r, http.StatusConflict, "Share links are not configured")
		return
	}
	pin, err := leafCertPinHex(e.root)
	if err != nil {
		writeShareError(w, r, http.StatusInternalServerError, "Connection unavailable")
		return
	}
	shareURL := p.publicShareURL(token)
	name := p.shareDisplayName(i, c)
	if acceptsShareHTML(r) {
		view := shareInvite{
			Client:   name,
			Host:     i.publicAddress(),
			ShareURL: shareURL,
			DeepLink: template.URL(shareDeepLink(shareURL, name)),
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		if err := inviteTemplate.Execute(w, view); err != nil {
			log.Print("render share invitation failed")
		}
		return
	}
	doc := shareSubscription{
		Version:   1,
		Name:      name,
		Addresses: []string{i.publicAddress()},
		SNI:       i.tlsName(),
		PinSHA256: pin,
		DeviceKey: hex.EncodeToString(deviceSeedBytes(c)),
		Transport: "auto",
		Stealth:   true,
		Padding:   true,
		HasIPv6:   true,
		DNS:       nil,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (p *panel) renderSettings(w http.ResponseWriter, s session, status int, message, issued string) {
	render(w, status, page{
		View:        "settings",
		CSRF:        s.csrf,
		Tokens:      p.data.Tokens,
		PublicURL:   p.data.PublicURL,
		IssuedToken: issued,
		Error:       message,
	})
}

func (p *panel) editPublicURL(w http.ResponseWriter, r *http.Request, s session) {
	raw := strings.TrimSpace(r.PostForm.Get("public_url"))
	normalized := ""
	if raw != "" {
		value, err := normalizePublicURL(raw)
		if err != nil {
			p.renderSettings(w, s, http.StatusBadRequest, err.Error(), "")
			return
		}
		normalized = value
	}
	data := p.data
	data.PublicURL = normalized
	data.audit("settings.public_url_updated", "")
	if err := atomicWrite(p.dir, data); err != nil {
		log.Print("save public URL: ", err)
		p.renderSettings(w, s, http.StatusConflict, "Could not save the public URL.", "")
		return
	}
	p.data = data
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (p *panel) shareClientLinkUI(w http.ResponseWriter, r *http.Request, s session) {
	inIndex, clientIndex, ok := p.findClient(r.PostForm.Get("id"), r.PostForm.Get("client"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if p.data.PublicURL == "" {
		p.page(w, s, "inbounds", "Set public HTTPS URL in Settings", http.StatusBadRequest)
		return
	}
	i := p.data.Inbounds[inIndex]
	c := i.Clients[clientIndex]
	if !p.shareAvailable(i, c) {
		p.page(w, s, "inbounds", "Connection unavailable.", http.StatusConflict)
		return
	}
	issued, err := p.issueShareForClient(inIndex, clientIndex)
	if err != nil {
		log.Print("issue share link: ", err)
		p.page(w, s, "inbounds", "Could not save the share link.", http.StatusConflict)
		return
	}
	data := p.pageData(s, "inbounds", "")
	data.ShareURL = issued.URL
	data.ShareClient = issued.ClientName
	render(w, http.StatusOK, data)
}

func (p *panel) revokeClientShareUI(w http.ResponseWriter, r *http.Request, s session) {
	inIndex, clientIndex, ok := p.findClient(r.PostForm.Get("id"), r.PostForm.Get("client"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := p.revokeShareForClient(inIndex, clientIndex); err != nil {
		log.Print("revoke share link: ", err)
		p.page(w, s, "inbounds", "Could not save the share link change.", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/inbounds#"+p.data.Inbounds[inIndex].ID, http.StatusSeeOther)
}
