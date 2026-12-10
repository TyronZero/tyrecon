package recon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestScanPassiveEmitsSourceEventsAndNeverTouchesNetwork(t *testing.T) {
	var events []Event
	r := Scan(context.Background(), Plan{Domain: "example.com", Profile: "passive",
		Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"a.example.com", "b.example.com"}}}},
		func(e Event) { events = append(events, e) })
	if len(r.Assets) != 2 || r.Status != "completo" {
		t.Fatalf("result=%+v", r)
	}
	if len(events) < 3 || events[0].Stage != "fuentes" || events[len(events)-1].Kind != "done" {
		t.Fatalf("events=%+v", events)
	}
	for _, e := range events {
		if e.Stage == "dns" || e.Stage == "web" {
			t.Fatalf("active stage ran in passive plan: %+v", e)
		}
	}
}

type slowResolver struct{}

func (slowResolver) LookupIP(ctx context.Context, name string) ([]net.IP, error) {
	if name == "a.example.com" || name == "b.example.com" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, &net.DNSError{IsNotFound: true, Name: name}
}

func TestScanDNSBudgetExpiryIsReportedNotSilent(t *testing.T) {
	l := DefaultLimits()
	l.DNSBudget = 50 * time.Millisecond
	r := Scan(context.Background(), Plan{Domain: "example.com", Profile: "standard", Active: true, Resolver: slowResolver{},
		HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, http.ErrNotSupported })}, Limits: l,
		Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"a.example.com", "b.example.com"}}}}, nil)
	found := false
	for _, x := range r.Limitations {
		if len(x) > 4 && x[:4] == "DNS:" {
			found = true
		}
	}
	if !found || r.Status == "completo" {
		t.Fatalf("status=%s limitations=%v", r.Status, r.Limitations)
	}
}

func TestScanCancelReturnsPartialInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Scan(ctx, Plan{Domain: "example.com", Profile: "passive", Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"a.example.com"}}}}, nil)
	if r.Status != "interrumpido" {
		t.Fatalf("status=%s", r.Status)
	}
}

type mapResolver map[string][]net.IP

func (m mapResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if v, ok := m[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: name}
}

func TestScanAddsInScopeCertificateNamesOnceAndIgnoresOutOfScope(t *testing.T) {
	calls := map[string]int{}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls[req.URL.Hostname()]++
		resp := htmlResp(req, 200, "ok", "x")
		if req.URL.Scheme == "https" {
			cert := &x509.Certificate{DNSNames: []string{"www.example.com", "hidden.example.com", "*.example.com", "evil.other.test", "dnsfail.example.com"}}
			resp.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		return resp, nil
	})}
	res := mapResolver{"www.example.com": {net.ParseIP("192.0.2.1")}, "hidden.example.com": {net.ParseIP("192.0.2.2")}}
	r := Scan(context.Background(), Plan{Domain: "example.com", Profile: "standard", Active: true, Resolver: res, HTTP: client,
		Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"www.example.com"}}}}, nil)
	byName := map[string]Asset{}
	for _, a := range r.Assets {
		byName[a.Name] = a
	}
	if byName["hidden.example.com"].Status != "confirmado" || byName["hidden.example.com"].Sources[0] != "tls-san" {
		t.Fatalf("assets=%+v", r.Assets)
	}
	if byName["dnsfail.example.com"].Status != "sin_resolucion" {
		t.Fatalf("dnsfail=%+v", byName["dnsfail.example.com"])
	}
	if _, bad := byName["evil.other.test"]; bad || calls["evil.other.test"] > 0 {
		t.Fatal("out-of-scope SAN name was added or contacted")
	}
	if calls["hidden.example.com"] != 2 { // https and http, one round only
		t.Fatalf("calls=%v", calls)
	}
}

func TestExpandLabelsNamesFromUnverifiedTLS(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "origin.example.com", Status: "candidato", Web: []WebCheck{{Scheme: "https", Port: 443, CertError: "unknown authority", CertSANs: []string{"san.example.com"}, Hosts: []string{"page.example.com"}}}}}}
	res := mapResolver{"san.example.com": {net.ParseIP("192.0.2.1")}, "page.example.com": {net.ParseIP("192.0.2.2")}}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, http.ErrNotSupported })}
	expandAll(context.Background(), &r, Plan{HTTP: client}, res, Limits{DNSWorkers: 2, WebWorkers: 2}, func(Event) {})
	sources := map[string]string{}
	for _, a := range r.Assets {
		if len(a.Sources) > 0 {
			sources[a.Name] = a.Sources[0]
		}
	}
	if sources["san.example.com"] != "tls-san-no-verificado" || sources["page.example.com"] != "web-enlace-no-verificado" {
		t.Fatalf("sources=%v", sources)
	}
}

func TestPermutationsDeriveVariantsOfSingleLabelNamesOnly(t *testing.T) {
	r := &Result{Domain: "example.com", Assets: []Asset{{Name: "api.example.com"}, {Name: "a.b.example.com"}, {Name: "api-dev.example.com"}}}
	got := map[string]bool{}
	for _, n := range permutations(r) {
		got[n] = true
	}
	for _, want := range []string{"dev-api.example.com", "api-staging.example.com", "api2.example.com"} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	if got["api-dev.example.com"] || got["dev-a.example.com"] {
		t.Fatal("known name repeated or multi-label name permuted")
	}
	for n := range got {
		if len(n) > 253 {
			t.Fatal("overlong name")
		}
	}
}

func TestScanKeepsOnlyResolvingNonWildcardPermutations(t *testing.T) {
	res := mapResolver{"www.example.com": {net.ParseIP("192.0.2.1")}, "www-dev.example.com": {net.ParseIP("192.0.2.9")}}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) { return nil, http.ErrNotSupported })}
	r := Scan(context.Background(), Plan{Domain: "example.com", Profile: "standard", Active: true, Resolver: res, HTTP: client,
		Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"www.example.com"}}}}, nil)
	var perm, other int
	for _, a := range r.Assets {
		if len(a.Sources) > 0 && a.Sources[0] == "permutacion" {
			perm++
			if a.Name != "www-dev.example.com" || a.Status != "confirmado" {
				t.Fatalf("unexpected permutation asset %+v", a)
			}
		} else {
			other++
		}
	}
	if perm != 1 || other != 1 {
		t.Fatalf("assets=%+v", r.Assets)
	}
}

func TestExtendedPortsAreProbedByNameOnlyWhenRequested(t *testing.T) {
	var ports []string
	var pm sync.Mutex
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		pm.Lock()
		ports = append(ports, req.URL.Host)
		pm.Unlock()
		return htmlResp(req, 503, "down", "x"), nil
	})}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "confirmado"}}}
	validateWeb(context.Background(), &r, client, 2, 0, extendedEndpoints, nil)
	if len(ports) != 6 || len(r.Assets[0].Web) != 6 || r.Assets[0].Web[2].Port != 8080 || r.Assets[0].Web[2].StatusCode != 503 {
		t.Fatalf("ports=%v web=%+v", ports, r.Assets[0].Web)
	}
	ports = nil
	r2 := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "confirmado"}}}
	ValidateWeb(context.Background(), &r2, client)
	if len(ports) != 2 {
		t.Fatalf("basic endpoints made %d requests", len(ports))
	}
}

type sleepProvider struct{ d time.Duration }

func (p sleepProvider) Name() string { return "sleep" }
func (p sleepProvider) Find(ctx context.Context, _ string) ([]Finding, error) {
	select {
	case <-time.After(p.d):
	case <-ctx.Done():
	}
	return nil, nil
}

func TestSourcesRunInParallel(t *testing.T) {
	start := time.Now()
	r := Run(context.Background(), "example.com", "passive", []Provider{sleepProvider{300 * time.Millisecond}, sleepProvider{300 * time.Millisecond}, sleepProvider{300 * time.Millisecond}})
	if el := time.Since(start); el > 600*time.Millisecond || len(r.Coverage) != 3 {
		t.Fatalf("sources ran sequentially: %v coverage=%d", el, len(r.Coverage))
	}
}

func TestScanRecursesUnderConfirmedNamesAndFollowsLinksInPages(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := htmlResp(req, 200, "ok", "x")
		if req.URL.Hostname() == "dev.example.com" && req.URL.Scheme == "https" {
			resp.Header.Set("Content-Security-Policy", "connect-src https://cdn-internal.example.com")
		}
		return resp, nil
	})}
	res := mapResolver{"dev.example.com": {net.ParseIP("192.0.2.1")}, "api.dev.example.com": {net.ParseIP("192.0.2.2")}, "cdn-internal.example.com": {net.ParseIP("192.0.2.3")}}
	r := Scan(context.Background(), Plan{Domain: "example.com", Profile: "standard", Active: true, Resolver: res, HTTP: client,
		Providers: []Provider{StaticProvider{ProviderName: "s", Names: []string{"dev.example.com"}}}}, nil)
	by := map[string]Asset{}
	for _, a := range r.Assets {
		by[a.Name] = a
	}
	if by["api.dev.example.com"].Status != "confirmado" || by["api.dev.example.com"].Sources[0] != "recursion" {
		t.Fatalf("recursion: %+v", r.Assets)
	}
	if by["cdn-internal.example.com"].Status != "confirmado" || by["cdn-internal.example.com"].Sources[0] != "web-enlace" {
		t.Fatalf("link: %+v", r.Assets)
	}
}
