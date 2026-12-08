package recon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidateWebChecksOnlyConfirmedAssetsAndRecordsTLS(t *testing.T) {
	var requests []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.URL.String())
		response := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: req}
		if req.URL.Scheme == "https" {
			response.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{NotAfter: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}}}
		}
		return response, nil
	})}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "confirmado"}, {Name: "b.example.com", Status: "candidato"}}}
	ValidateWeb(context.Background(), &r, client)
	if len(requests) != 2 || requests[0] != "https://a.example.com/" || requests[1] != "http://a.example.com/" {
		t.Fatalf("requests=%v", requests)
	}
	if len(r.Assets[0].Web) != 2 || r.Assets[0].Web[0].StatusCode != 200 || r.Assets[0].Web[0].TLSVersion != "TLS 1.3" || r.Assets[0].Web[0].CertNotAfter.IsZero() {
		t.Fatalf("web=%+v", r.Assets[0].Web)
	}
	if len(r.Assets[1].Web) != 0 {
		t.Fatalf("unconfirmed asset probed: %+v", r.Assets[1])
	}
}

func TestValidateWebDoesNotFollowRedirect(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://other.test/"}}, Body: http.NoBody, Request: req}, nil
	})}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "confirmado"}}}
	ValidateWeb(context.Background(), &r, client)
	if requests != 2 || r.Assets[0].Web[0].StatusCode != 302 {
		t.Fatalf("requests=%d web=%+v", requests, r.Assets[0].Web)
	}
}

func TestValidateWebCanInspectHistoricalNameOnWildcardDNS(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header), Request: req}, nil
	})}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "www.example.com", Status: "wildcard"}}}
	ValidateWeb(context.Background(), &r, client)
	if requests != 4 || r.Assets[0].Status != "wildcard" || len(r.Assets[0].Web) != 2 { // 2 asset + 2 control requests
		t.Fatalf("requests=%d asset=%+v", requests, r.Assets[0])
	}
}

func TestIsPublicIPRejectsInternalRanges(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1"} {
		if IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s treated as public", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "2606:4700::1111"} {
		if !IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s treated as non-public", s)
		}
	}
}

func TestDefaultWebClientBlocksLoopbackServer(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	resp, err := publicOnlyClient().Head(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	if err == nil || hit {
		t.Fatalf("loopback reached: err=%v hit=%v", err, hit)
	}
}

func htmlResp(req *http.Request, status int, title, server string) *http.Response {
	h := make(http.Header)
	h.Set("Server", server)
	return &http.Response{StatusCode: status, Header: h, Request: req, Body: io.NopCloser(strings.NewReader("<html><head><TITLE>\n " + title + " </title></head></html>"))}
}

func TestValidateWebMarksNameDistinctFromWildcardControl(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() == "real.example.com" {
			return htmlResp(req, 200, "Panel real", "nginx"), nil
		}
		return htmlResp(req, 200, "Parked", "cdn"), nil // every other name, including the random control
	})}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "real.example.com", Status: "wildcard"}, {Name: "fake.example.com", Status: "wildcard"}}}
	ValidateWeb(context.Background(), &r, client)
	if r.Assets[0].Status != "wildcard_distinto" || r.Assets[1].Status != "wildcard" {
		t.Fatalf("statuses=%s,%s", r.Assets[0].Status, r.Assets[1].Status)
	}
}

func TestFetchWebExtractsFingerprintAndStripsControlCharacters(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := htmlResp(req, 200, "Hola\x1b[31m rojo &amp; azul", "ngi\x07nx")
		resp.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{DNSNames: []string{"a.example.com"}}}}
		return resp, nil
	})}
	c := fetchWeb(context.Background(), client, webEndpoint{"https", 443}, "a.example.com", "example.com")
	if c.Title != "Hola [31m rojo & azul" || c.Server != "ngi nx" || len(c.CertSANs) != 1 {
		t.Fatalf("check=%+v", c)
	}
	if strings.ContainsAny(c.Title+c.Server, "\x1b\x07") {
		t.Fatal("control characters kept")
	}
}

func TestFetchWebWorksOnSelfSignedCertAndHarvestsNames(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "connect-src https://api.example.com")
		w.Header().Set("Location", "https://login.example.com/x")
		if r.URL.Path == "/app.js" {
			_, _ = w.Write([]byte(`var u="https://hidden.example.com/v1"; var o="https://evil.other.org"`))
			return
		}
		_, _ = w.Write([]byte(`<title>Hola</title><meta name="generator" content="WP 6"><script src="/app.js"></script><a href="https://www.example.com">x</a>`))
	}))
	defer srv.Close()
	// Dial the test server whatever the requested host is.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, srv.Listener.Addr().String())
	}
	c := fetchWeb(context.Background(), &http.Client{Transport: tr}, webEndpoint{"https", 443}, "a.example.com", "example.com")
	if c.Error != "" || c.Title != "Hola" || c.CertError == "" {
		t.Fatalf("check=%+v", c)
	}
	got := strings.Join(c.Hosts, ",")
	for _, want := range []string{"api.example.com", "login.example.com", "hidden.example.com", "www.example.com"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "other.org") || len(c.MissingHeaders) == 0 || !strings.Contains(strings.Join(c.Tech, ","), "WP 6") {
		t.Fatalf("check=%+v", c)
	}
}

func TestPublicOnlyClientVerifiesServerCertificates(t *testing.T) {
	tr, ok := publicOnlyClient().Transport.(*http.Transport)
	if !ok {
		t.Fatal("expected an HTTP transport")
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("the normal web client accepts unverified certificates")
	}
}

func TestFetchWebRetainsDiagnosticFingerprintAfterCertificateFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<title>diagnostic page</title>"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	client := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
	check := fetchWeb(context.Background(), client, webEndpoint{"https", addr.Port}, addr.IP.String(), "")
	if check.Error != "" || check.StatusCode != 200 || check.Title != "diagnostic page" || check.CertError == "" {
		t.Fatalf("expected a marked diagnostic fingerprint, got %+v", check)
	}
}

func TestFetchWebDiagnosticRequestSendsNoCookiesAndStopsAtRedirect(t *testing.T) {
	type seenRequest struct{ cookie, path string }
	requests := make(chan seenRequest, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- seenRequest{r.Header.Get("Cookie"), r.URL.Path}
		if r.URL.Path == "/next" {
			return
		}
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "private"}})
	client := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone(), Jar: jar}
	check := fetchWeb(context.Background(), client, webEndpoint{"https", addr.Port}, addr.IP.String(), "")
	var got seenRequest
	select {
	case got = <-requests:
	default:
		t.Fatal("diagnostic server received no request")
	}
	if check.Error != "" || check.StatusCode != http.StatusFound || check.CertError == "" || got.cookie != "" || got.path != "/" || len(requests) != 0 {
		t.Fatalf("diagnostic request sent cookies or followed a redirect: check=%+v request=%+v", check, got)
	}
}

func TestFetchWebTrustsConnectionVerifiedByCustomRoot(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<title>trusted page</title>"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	check := fetchWeb(context.Background(), srv.Client(), webEndpoint{"https", addr.Port}, addr.IP.String(), "")
	if check.Error != "" || check.StatusCode != 200 || check.Title != "trusted page" || check.CertError != "" {
		t.Fatalf("verified custom root was treated as untrusted: %+v", check)
	}
}
