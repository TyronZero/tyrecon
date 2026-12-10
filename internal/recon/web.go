package recon

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicOnlyClient refuses to connect to non-public addresses, checked at dial
// time so DNS rebinding cannot slip past ValidateDNS. Proxy is disabled so the
// check sees the real destination.
// Known limit: 6to4/NAT64 prefixes are not unwrapped, add if such targets matter.
func publicOnlyClient() *http.Client {
	dialer := publicOnlyDialer()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = dialer.DialContext
	return &http.Client{Transport: tr}
}

// publicOnlyDialer resolves names with the scan's resolvers (--dns, else Go's default: unchanged)
// and refuses non-public addresses at connect time.
func publicOnlyDialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Resolver: stdResolver(), Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !IsPublicIP(ip) {
			return fmt.Errorf("IP no pública bloqueada: %s", host)
		}
		return nil
	}}
}

// diagnosticTLSClient keeps the caller's dial restrictions but sends no cookies
// and accepts an invalid certificate only after a verified request failed for
// that reason. Its response must be marked untrusted by fetchWeb.
func diagnosticTLSClient(client *http.Client) *http.Client {
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil
	}
	copy := *client
	copy.Jar = nil
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	clone := tr.Clone()
	if clone.TLSClientConfig == nil {
		clone.TLSClientConfig = &tls.Config{}
	} else {
		clone.TLSClientConfig = clone.TLSClientConfig.Clone()
	}
	clone.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec -- diagnostic response is marked untrusted
	copy.Transport = clone
	return &copy
}

func IsPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip))
}

// ValidateWeb performs bounded HEAD requests for DNS-confirmed names and
// historical names whose DNS answer matches the wildcard control.
// Redirects are reported but never followed to another endpoint.
func ValidateWeb(ctx context.Context, r *Result, client *http.Client) {
	d := DefaultLimits()
	validateWeb(ctx, r, client, d.WebWorkers, d.WebQPS, basicEndpoints, nil)
}

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// clean removes control characters (terminal escapes) from remote-controlled
// text and bounds its length.
func clean(s string, n int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

const (
	maxBody    = 512 << 10
	maxScripts = 5
	maxScript  = 1 << 20
	maxHosts   = 50
)

var (
	pctRE      = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	uRE        = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	scriptRE   = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	metaGenRE  = regexp.MustCompile(`(?is)<meta[^>]+name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']`)
	secHeaders = []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"}
)

// harvestHosts returns the unique in-scope hostnames mentioned in text.
func harvestHosts(text, scope string) []string {
	// \uXXXX (JSON escapes, e.g. "\u002f") become their character in one pass, only when it is printable
	// ASCII; any other escape becomes a space so "\u2215api.example.com" does not read as host "u2215api...". Two %XX passes then undo double encoding (%252F).
	text = uRE.ReplaceAllStringFunc(text, func(m string) string {
		if c, _ := strconv.ParseUint(m[2:], 16, 16); c >= 0x20 && c < 0x7f {
			return string(rune(c))
		}
		return " "
	})
	for i := 0; i < 2; i++ {
		text = pctRE.ReplaceAllStringFunc(text, func(m string) string {
			b, _ := strconv.ParseUint(m[1:], 16, 8)
			return string([]byte{byte(b)})
		})
	}
	re := regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+` + regexp.QuoteMeta(scope))
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(text, -1) {
		name, err := NormalizeAsset(m, scope)
		if err != nil || name != strings.ToLower(m) || seen[name] || len(out) >= maxHosts {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// verifyCert says why the served certificate is not trusted for host, or "".
func verifyCert(cs *tls.ConnectionState, host string) string {
	if len(cs.PeerCertificates) == 0 {
		return "sin certificado"
	}
	pool := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	if _, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool}); err != nil {
		return clean(err.Error(), 160)
	}
	return ""
}

// fetchWeb makes one bounded GET and records a fingerprint. Redirects are not followed.
// scope is the registrable domain used to harvest in-scope names from the response.
func fetchWeb(ctx context.Context, client *http.Client, ep webEndpoint, host, scope string) WebCheck {
	check := WebCheck{Scheme: ep.scheme, Port: ep.port}
	safeClient := *client
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	usedClient := &safeClient
	base := ep.scheme + "://" + host
	if !ep.isDefault() {
		base += ":" + strconv.Itoa(ep.port)
	}
	// Alternate ports are usually closed or filtered: do not wait the full timeout on them.
	timeout := 8 * time.Second
	if !ep.isDefault() {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		check.Error = err.Error()
		return check
	}
	resp, err := usedClient.Do(req)
	if err != nil && ep.scheme == "https" {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			if diagnostic := diagnosticTLSClient(usedClient); diagnostic != nil {
				defer diagnostic.CloseIdleConnections()
				// Client.Do may add Jar cookies to req. Build a fresh request so
				// the diagnostic connection cannot inherit any credentials.
				probe, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
				if requestErr != nil {
					check.Error = requestErr.Error()
					return check
				}
				resp, err = diagnostic.Do(probe)
				if err == nil {
					usedClient = diagnostic
					check.CertError = clean(certErr.Error(), 160)
				}
			}
		}
	}
	if err != nil {
		check.Error, check.netErr = err.Error(), err
		return check
	}
	defer resp.Body.Close()
	check.StatusCode = resp.StatusCode
	check.Server = clean(resp.Header.Get("Server"), 80)
	check.Location = clean(resp.Header.Get("Location"), 200)
	if resp.TLS != nil {
		check.TLSVersion = tlsVersion(resp.TLS.Version)
		if check.CertError == "" && len(resp.TLS.VerifiedChains) == 0 {
			check.CertError = verifyCert(resp.TLS, host)
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			check.CertNotAfter = cert.NotAfter
			check.CertIssuer = clean(cert.Issuer.CommonName, 80)
			for _, n := range cert.DNSNames[:min(len(cert.DNSNames), 100)] {
				check.CertSANs = append(check.CertSANs, clean(n, 253))
			}
		}
		for _, h := range secHeaders {
			if resp.Header.Get(h) == "" {
				check.MissingHeaders = append(check.MissingHeaders, h)
			}
		}
	}
	for _, h := range []string{"Server", "X-Powered-By", "X-Generator", "X-AspNet-Version"} {
		if v := clean(resp.Header.Get(h), 60); v != "" {
			check.Tech = append(check.Tech, v)
		}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if m := titleRE.FindSubmatch(body); m != nil {
		check.Title = clean(html.UnescapeString(string(m[1])), 120)
	}
	if m := metaGenRE.FindSubmatch(body); m != nil {
		check.Tech = append(check.Tech, clean(string(m[1]), 60))
	}
	check.TakeoverHint = takeoverMarker(string(body))
	if scope != "" {
		text := string(body) + " " + resp.Header.Get("Location") + " " + resp.Header.Get("Content-Security-Policy") +
			" " + resp.Header.Get("Link") + " " + resp.Header.Get("Access-Control-Allow-Origin") + " " + strings.Join(resp.Header.Values("Set-Cookie"), " ")
		if ep.isDefault() {
			text += " " + fetchScripts(ctx, usedClient, base, host, body)
		}
		check.Hosts = harvestHosts(text, scope)
	}
	return check
}

// fetchScripts downloads a few same-host scripts so names referenced in them are found.
// Scripts on other hosts are never fetched.
func fetchScripts(ctx context.Context, client *http.Client, base, host string, body []byte) string {
	root, err := url.Parse(base + "/")
	if err != nil {
		return ""
	}
	var out strings.Builder
	n := 0
	for _, m := range scriptRE.FindAllSubmatch(body, -1) {
		if n >= maxScripts || ctx.Err() != nil {
			break
		}
		ref, err := root.Parse(html.UnescapeString(string(m[1])))
		if err != nil || ref.Hostname() != host || (ref.Scheme != "http" && ref.Scheme != "https") {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref.String(), nil)
		if err != nil {
			continue
		}
		n++
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxScript))
		resp.Body.Close()
		out.Write(b)
		out.WriteByte(' ')
	}
	return out.String()
}

// PrimaryWeb returns the first web check that answered (https 443, http 80, then alternates).
func PrimaryWeb(checks []WebCheck) (WebCheck, bool) {
	for _, c := range checks {
		if c.Error == "" && c.StatusCode > 0 {
			return c, true
		}
	}
	return WebCheck{}, false
}

func sameFingerprint(a, b WebCheck) bool {
	return a.StatusCode == b.StatusCode && a.Title == b.Title && a.Server == b.Server
}

// differsFromControl reports whether an asset's web answers differ from the
// answers of a random name under the same wildcard, scheme by scheme.
func differsFromControl(checks, control []WebCheck) bool {
	for i, c := range checks {
		if i >= len(control) {
			break
		}
		ctl := control[i]
		switch {
		case c.Error == "" && ctl.Error != "":
			return true
		case c.Error == "" && ctl.Error == "" && !sameFingerprint(c, ctl):
			return true
		}
	}
	return false
}

// webEndpoint is a scheme and port probed by name (never by raw IP).
type webEndpoint struct {
	scheme string
	port   int
}

func (e webEndpoint) isDefault() bool {
	return e.scheme == "https" && e.port == 443 || e.scheme == "http" && e.port == 80
}

var (
	basicEndpoints = []webEndpoint{{"https", 443}, {"http", 80}}
	// extendedEndpoints adds the usual alternate web ports.
	extendedEndpoints = []webEndpoint{{"https", 443}, {"http", 80}, {"http", 8080}, {"https", 8443}, {"http", 8000}, {"http", 8888}}
)

func validateWeb(ctx context.Context, r *Result, client *http.Client, workers, qps int, endpoints []webEndpoint, progress func(done, total int, note string)) {
	if client == nil {
		client = publicOnlyClient()
	}
	safeClient := *client
	if safeClient.Timeout == 0 {
		safeClient.Timeout = 10 * time.Second
	}
	safeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var targets []int
	hasWildcard := false
	for i := range r.Assets {
		a := &r.Assets[i]
		name, err := NormalizeAsset(a.Name, r.Domain)
		if (a.Status == "confirmado" || a.Status == "wildcard") && err == nil && name == a.Name {
			targets = append(targets, i)
			hasWildcard = hasWildcard || a.Status == "wildcard"
		}
	}
	schemes := endpoints
	var control []WebCheck
	if hasWildcard {
		nonce := make([]byte, 8)
		_, _ = rand.Read(nonce)
		host := hex.EncodeToString(nonce) + "." + r.Domain
		for _, s := range schemes {
			control = append(control, fetchWeb(ctx, &safeClient, s, host, ""))
		}
	}
	// Every host x endpoint pair is its own task: a filtered port no longer stalls the others.
	results := make([][]WebCheck, len(targets))
	for i := range results {
		results[i] = make([]WebCheck, len(schemes))
	}
	var mu sync.Mutex
	var done int
	total := len(targets) * len(schemes)
	incomplete := netGateFrom(ctx).forEach(ctx, total, workers, qps, func(ctx context.Context, n int) error {
		ti, ei := n/len(schemes), n%len(schemes)
		name := r.Assets[targets[ti]].Name
		check := fetchWeb(ctx, &safeClient, schemes[ei], name, r.Domain)
		mu.Lock()
		results[ti][ei] = check
		done++
		d := min(done, total) // a retried operation is counted again
		mu.Unlock()
		if progress != nil {
			note := ""
			if check.Error == "" {
				note = fmt.Sprintf("%s:%d → %d %s", name, check.Port, check.StatusCode, check.Title)
			}
			progress(d, total, strings.TrimSpace(note))
		}
		return check.netErr
	})
	// Unchecked for lack of connection is not "no web service": say so on the check itself.
	for _, n := range incomplete {
		ti, ei := n/len(schemes), n%len(schemes)
		results[ti][ei] = WebCheck{Scheme: schemes[ei].scheme, Port: schemes[ei].port, Error: "no comprobado: se perdió la conexión", netErr: results[ti][ei].netErr}
	}
	netGateFrom(ctx).tally("web", len(incomplete), total)
	failed := 0
	for ti := range results {
		for ei, c := range results[ti] {
			if c.Error != "" && schemes[ei].isDefault() && !strings.HasPrefix(c.Error, "no comprobado:") { // alternate ports are expected to be closed
				failed++
			}
		}
	}
	for ti, idx := range targets {
		a := &r.Assets[idx]
		if ctx.Err() != nil && results[ti][0].Scheme == "" {
			continue // never probed
		}
		a.Web = results[ti]
		// A web answer unlike a random name's means the name is configured on its own.
		if a.Status == "wildcard" && len(control) == len(a.Web) && differsFromControl(a.Web, control) {
			a.Status = "wildcard_distinto"
		}
	}
	if failed > 0 { // closed ports and invalid certificates are normal; detail is per asset
		r.Limitations = append(r.Limitations, fmt.Sprintf("Web: %d comprobaciones sin respuesta (puerto cerrado, tiempo agotado o certificado no válido); detalle en cada activo", failed))
	}
	if ctx.Err() != nil {
		r.Status = "interrumpido"
	}
	r.FinishedAt = time.Now().UTC()
}

func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}
