package recon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type fakeResolver struct {
	values   map[string][]net.IP
	wildcard []net.IP
}

type errorResolver struct{}

func (errorResolver) LookupIP(_ context.Context, _ string) ([]net.IP, error) {
	return nil, errors.New("timeout")
}
func TestValidateDNSDoesNotCallTimeoutNonexistent(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	ValidateDNS(context.Background(), &r, errorResolver{})
	if r.Assets[0].Status != "no_comprobado" || len(r.Limitations) == 0 {
		t.Fatalf("result=%+v", r)
	}
}

type missingWildcardResolver struct{}

func (missingWildcardResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if name == "a.example.com" {
		return []net.IP{net.ParseIP("192.0.2.30")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func TestValidateDNSAcceptsExpectedMissingWildcardControl(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	ValidateDNS(context.Background(), &r, missingWildcardResolver{})
	if r.Assets[0].Status != "confirmado" || len(r.Limitations) != 0 {
		t.Fatalf("result=%+v", r)
	}
}

func (f fakeResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if v, ok := f.values[name]; ok {
		return v, nil
	}
	return f.wildcard, nil
}

func TestValidateDNSConfirmsDistinctRecords(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}, {Name: "missing.example.com", Status: "candidato"}}}
	v := fakeResolver{values: map[string][]net.IP{"a.example.com": {net.ParseIP("192.0.2.10")}, "missing.example.com": nil}}
	ValidateDNS(context.Background(), &r, v)
	if r.Assets[0].Status != "confirmado" || len(r.Assets[0].IPs) != 1 || r.Assets[0].IPs[0] != "192.0.2.10" {
		t.Fatalf("asset=%+v", r.Assets[0])
	}
	if r.Assets[1].Status != "sin_resolucion" {
		t.Fatalf("asset=%+v", r.Assets[1])
	}
}

func TestValidateDNSDoesNotConfirmWildcard(t *testing.T) {
	ip := net.ParseIP("192.0.2.20")
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	v := fakeResolver{values: map[string][]net.IP{"a.example.com": {ip}}, wildcard: []net.IP{ip}}
	ValidateDNS(context.Background(), &r, v)
	if r.Assets[0].Status != "wildcard" {
		t.Fatalf("asset=%+v", r.Assets[0])
	}
}

type cnameResolver struct{ fakeResolver }

func (cnameResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	if name == "a.example.com" {
		return "edge.cdn.test.", nil
	}
	return name + ".", nil
}

func TestValidateDNSRecordsCNAMEWithoutClaimingProvider(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	resolver := cnameResolver{fakeResolver{values: map[string][]net.IP{"a.example.com": {net.ParseIP("192.0.2.10")}}}}
	ValidateDNS(context.Background(), &r, resolver)
	if len(r.Assets[0].CNAMEs) != 1 || r.Assets[0].CNAMEs[0] != "edge.cdn.test" {
		t.Fatalf("asset=%+v", r.Assets[0])
	}
}

// rotatingResolver answers random control names with a changing IP, like a balancer.
type rotatingResolver struct {
	calls  *int
	assets map[string][]net.IP
}

func (r rotatingResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if v, ok := r.assets[name]; ok {
		return v, nil
	}
	*r.calls++
	return []net.IP{net.ParseIP([]string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}[(*r.calls-1)%3])}, nil
}

func TestValidateDNSRecognizesRotatingWildcard(t *testing.T) {
	calls := 0
	res := rotatingResolver{&calls, map[string][]net.IP{"a.example.com": {net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.3")}}}
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	ValidateDNS(context.Background(), &r, res)
	if r.Assets[0].Status != "wildcard" {
		t.Fatalf("asset=%+v", r.Assets[0])
	}
}

type controlFailsResolver struct{}

func (controlFailsResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if name == "a.example.com" {
		return []net.IP{net.ParseIP("192.0.2.10")}, nil
	}
	return nil, errors.New("SERVFAIL")
}

func TestValidateDNSDoesNotConfirmWhenControlFails(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	ValidateDNS(context.Background(), &r, controlFailsResolver{})
	if r.Assets[0].Status != "no_comprobado" || len(r.Limitations) == 0 {
		t.Fatalf("result=%+v", r)
	}
}

// flakyResolver times out on the first lookup of each name and answers on the retry.
type flakyResolver struct{ seen map[string]int }

func (f *flakyResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	f.seen[name]++
	if name != "a.example.com" { // wildcard control: no wildcard
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	if f.seen[name] == 1 {
		return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
	}
	return []net.IP{net.ParseIP("203.0.113.9")}, nil
}
func (*flakyResolver) LookupAddr(context.Context, string) ([]string, error) { return nil, nil }
func (*flakyResolver) LookupTXT(context.Context, string) ([]string, error)  { return nil, nil }

func TestValidateDNSRetriesTimeoutsAndStaysComplete(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: []Asset{{Name: "a.example.com", Status: "candidato"}}}
	ValidateDNS(context.Background(), &r, &flakyResolver{seen: map[string]int{}})
	if r.Assets[0].Status != "confirmado" || r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("timeout was not retried: %s %s %v", r.Assets[0].Status, r.Status, r.Limitations)
	}
}

type failResolver struct{ err error }

func (f failResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	return nil, f.err
}

func manyAssets(n int) []Asset {
	as := make([]Asset, n)
	for i := range as {
		as[i] = Asset{Name: fmt.Sprintf("h%d.example.com", i), Status: "candidato"}
	}
	return as
}

func TestValidateDNSMostlyTimeoutsIsPartial(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(25)}
	ValidateDNS(context.Background(), &r, failResolver{&net.DNSError{Err: "i/o timeout", IsTimeout: true}})
	if r.Status != "parcial" || !strings.Contains(strings.Join(r.Limitations, "\n"), "El DNS no respondió: 26 de 26") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations[len(r.Limitations)-1:])
	}
}

func TestValidateDNSMassiveNXDOMAINIsNotFailure(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(25)}
	ValidateDNS(context.Background(), &r, failResolver{&net.DNSError{Err: "no such host", IsNotFound: true}})
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestValidateDNSFewFailuresDoNotTrigger(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(10)}
	ValidateDNS(context.Background(), &r, failResolver{errors.New("timeout")})
	if r.Status != "completo" || strings.Contains(strings.Join(r.Limitations, "\n"), "El DNS no respondió") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestDNSGuessReportsUnreliableResolver(t *testing.T) {
	labels := make([]string, 30)
	for i := range labels {
		labels[i] = fmt.Sprintf("l%d", i)
	}
	// control OK (NXDOMAIN), then every guess times out
	res := &seqResolver{}
	_, err := DNSGuess{Labels: labels, Resolver: res, QPS: -1}.Find(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "El DNS no respondió") {
		t.Fatalf("err=%v", err)
	}
}

// retryResolver times out the first lookup of the first n asset names (those starting with "h") and then answers.
type retryResolver struct {
	mu   sync.Mutex
	seen map[string]bool
	n    int
}

func (f *retryResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if !strings.HasPrefix(name, "h") { // wildcard control
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var i int
	fmt.Sscanf(name, "h%d.", &i)
	if i < f.n && !f.seen[name] {
		if f.seen == nil {
			f.seen = map[string]bool{}
		}
		f.seen[name] = true
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return []net.IP{net.ParseIP("192.0.2.1")}, nil
}

func TestValidateDNSRecoveredRetriesWarnWithoutChangingStatus(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(25)}
	ValidateDNS(context.Background(), &r, &retryResolver{n: 25})
	if r.Status != "completo" || len(r.Limitations) != 1 || !strings.HasPrefix(r.Limitations[0], "DNS inestable: 25 de 28 consultas necesitaron reintentos; el escaneo se completó") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
	for _, a := range r.Assets {
		if a.Status != "confirmado" {
			t.Fatalf("%s=%s", a.Name, a.Status)
		}
	}
}

func TestValidateDNSFewRecoveredRetriesStaySilent(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(25)}
	ValidateDNS(context.Background(), &r, &retryResolver{n: 3})
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestValidateDNSDeadResolverDoesNotAlsoSayUnstable(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(25)}
	ValidateDNS(context.Background(), &r, failResolver{&net.DNSError{Err: "i/o timeout", IsTimeout: true}})
	if got := strings.Join(r.Limitations, "\n"); strings.Contains(got, "DNS inestable") {
		t.Fatalf("%s", got)
	}
}

func TestValidateDNSWildcardControlCountsAsAQuery(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(19)}
	ValidateDNS(context.Background(), &r, failResolver{&net.DNSError{Err: "i/o timeout", IsTimeout: true}})
	got := strings.Join(r.Limitations, "\n")
	if r.Status != "parcial" || !strings.HasPrefix(r.Limitations[0], "El DNS no respondió: 20 de 20") || strings.Count(got, "No se pudo establecer control wildcard") != 1 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

// failFirst times out assets h0..h(n-1) and answers every other lookup (wildcard control: NXDOMAIN).
type failFirst struct{ n int }

func (f failFirst) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	var i int
	if _, err := fmt.Sscanf(name, "h%d.", &i); err != nil {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	if i < f.n {
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return []net.IP{net.ParseIP("192.0.2.1")}, nil
}

func TestValidateDNSCountsAllThreeControlQueries(t *testing.T) {
	// 18 failed assets + 3 successful control queries = 21 real queries (>= 20); counting the control as 1 gave 19.
	r := Result{Domain: "example.com", Status: "completo", Assets: manyAssets(18)}
	ValidateDNS(context.Background(), &r, failFirst{n: 18})
	if r.Status != "parcial" || !strings.HasPrefix(r.Limitations[0], "El DNS no respondió: 18 de 21") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestDNSUnstableNoticeIsSingleAndAccumulatesAcrossBatches(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo"}
	l := Limits{DNSWorkers: 8, DNSQPS: 100, WebWorkers: 1, WebQPS: -1}
	batch := func(prefix string) []string {
		names := make([]string, 12)
		for i := range names {
			names[i] = fmt.Sprintf("h%d.%s.example.com", i, prefix)
		}
		return names
	}
	res := &retryAll{}
	addAndValidate(context.Background(), &r, Plan{}, res, l, func(Event) {}, "a", batch("a"))
	addAndValidate(context.Background(), &r, Plan{}, res, l, func(Event) {}, "b", batch("b"))
	n := 0
	for _, lim := range r.Limitations {
		if strings.HasPrefix(lim, "DNS inestable") {
			n++
			if !strings.HasPrefix(lim, "DNS inestable: 24 de 30 consultas") {
				t.Errorf("cifras no acumuladas: %q", lim)
			}
		}
	}
	if n != 1 || r.Status != "completo" {
		t.Fatalf("avisos=%d status=%s lim=%v", n, r.Status, r.Limitations)
	}
}

// retryAll times out the first lookup of every host name (not the wildcard control), then answers.
type retryAll struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (f *retryAll) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if !strings.HasPrefix(name, "h") {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if !f.seen[name] {
		f.seen[name] = true
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return []net.IP{net.ParseIP("192.0.2.1")}, nil
}

type seqResolver struct{ n atomic.Int64 }

func (s *seqResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if s.n.Add(1) <= 3 {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}

func guessLabels(n int) []string {
	labels := make([]string, n)
	for i := range labels {
		labels[i] = fmt.Sprintf("l%d", i)
	}
	return labels
}

func TestRunDeadDNSGuessWithOtherSourceIsPartialAndFirst(t *testing.T) {
	r := Run(context.Background(), "example.com", "standard", []Provider{
		StaticProvider{ProviderName: "s", Names: []string{"a.example.com"}},
		DNSGuess{Labels: guessLabels(30), Resolver: &seqResolver{}, QPS: -1},
	})
	if r.Status != "parcial" || len(r.Limitations) == 0 || !strings.HasPrefix(r.Limitations[0], "El DNS no respondió") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunNXDOMAINGuessKeepsScanComplete(t *testing.T) {
	r := Run(context.Background(), "example.com", "standard", []Provider{
		StaticProvider{ProviderName: "s", Names: []string{"a.example.com"}},
		DNSGuess{Labels: guessLabels(30), Resolver: failResolver{&net.DNSError{Err: "no such host", IsNotFound: true}}, QPS: -1},
	})
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunInterruptedPrevailsOverDeadDNS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Run(ctx, "example.com", "standard", []Provider{DNSGuess{Labels: guessLabels(30), Resolver: &seqResolver{}, QPS: -1}})
	if r.Status != "interrumpido" {
		t.Fatalf("status=%s", r.Status)
	}
	r = Result{Status: "interrumpido"}
	markDNSUnreliable(&r, "El DNS no respondió: x")
	if r.Status != "interrumpido" {
		t.Fatalf("markDNSUnreliable lowered status to %s", r.Status)
	}
}

func TestAddAndValidateDeadDNSDegradesMainResult(t *testing.T) {
	r := Result{Domain: "example.com", Status: "completo", Limitations: []string{"previa"}}
	names := make([]string, 25)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example.com", i)
	}
	res := failResolver{&net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	addAndValidate(context.Background(), &r, Plan{}, res, Limits{DNSWorkers: 8, DNSQPS: 100, WebWorkers: 1, WebQPS: -1}, func(Event) {}, "tls-san", names)
	if r.Status != "parcial" || !strings.HasPrefix(r.Limitations[0], "El DNS no respondió: 26 de 26") {
		t.Fatalf("status=%s lim0=%q", r.Status, r.Limitations[0])
	}
}

type recResolver struct {
	mx  []*net.MX
	ns  []*net.NS
	txt []string
	err error // returned by every lookup when set
}

func (r recResolver) fail() error {
	if r.err != nil {
		return r.err
	}
	return nil
}
func (r recResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	if e := r.fail(); e != nil || len(r.mx) > 0 {
		return r.mx, e
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (r recResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	if e := r.fail(); e != nil || len(r.ns) > 0 {
		return r.ns, e
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (r recResolver) LookupTXT(context.Context, string) ([]string, error) {
	if e := r.fail(); e != nil || len(r.txt) > 0 {
		return r.txt, e
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

const missingMsg = "El dominio ginatucchi.com no tiene registros DNS ni activos conocidos: compruebe que está bien escrito."

func apexIs(nx bool, err error) func(context.Context, string) (bool, error) {
	return func(context.Context, string) (bool, error) { return nx, err }
}

// runRecords scans with an apex that answers NXDOMAIN, unless the test says otherwise.
func runRecords(ctx context.Context, res recResolver, extra ...Provider) Result {
	return runRecordsApex(ctx, res, apexIs(true, nil), extra...)
}

func runRecordsApex(ctx context.Context, res recResolver, apex func(context.Context, string) (bool, error), extra ...Provider) Result {
	return Run(ctx, "ginatucchi.com", "standard", append([]Provider{DNSRecords{Resolver: res, apexNX: apex}}, extra...))
}

func TestRunNonexistentDomainIsPartialWithFirstLimitation(t *testing.T) {
	r := runRecords(context.Background(), recResolver{})
	if r.Status != "parcial" || len(r.Limitations) == 0 || r.Limitations[0] != missingMsg {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunDomainWithRecordsHasNoMissingWarning(t *testing.T) {
	r := runRecords(context.Background(), recResolver{mx: []*net.MX{{Host: "mx.ginatucchi.com."}}, ns: []*net.NS{{Host: "ns1.ginatucchi.com."}}})
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunDomainWithOnlyMXAndNSOutsideScopeHasNoMissingWarning(t *testing.T) {
	r := runRecords(context.Background(), recResolver{mx: []*net.MX{{Host: "mail.example.net."}}, ns: []*net.NS{{Host: "ns.example.net."}}})
	if r.Status != "completo" || len(r.Limitations) != 0 || len(r.Assets) != 0 {
		t.Fatalf("status=%s lim=%v assets=%d", r.Status, r.Limitations, len(r.Assets))
	}
}

func TestRunDeadDNSGivesDNSWarningNotMissingDomain(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	r := runRecords(context.Background(), recResolver{err: timeout}, DNSGuess{Labels: guessLabels(30), Resolver: &seqResolver{}, QPS: -1})
	if r.Status != "parcial" || !strings.HasPrefix(r.Limitations[0], "El DNS no respondió") || strings.Contains(strings.Join(r.Limitations, "\n"), "no tiene registros DNS") {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
	r = runRecords(context.Background(), recResolver{err: timeout})
	if strings.Contains(strings.Join(r.Limitations, "\n"), "no tiene registros DNS") {
		t.Fatalf("timeouts alone read as missing domain: %v", r.Limitations)
	}
}

func TestRunApexWithOnlyARecordHasNoMissingWarning(t *testing.T) {
	r := runRecordsApex(context.Background(), recResolver{}, apexIs(false, nil)) // NOERROR/NODATA: the name exists
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunApexUndeterminedIsNeverMissing(t *testing.T) {
	r := runRecordsApex(context.Background(), recResolver{}, apexIs(false, errors.New("SERVFAIL o caducado")))
	if r.Status != "completo" || len(r.Limitations) != 0 {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

func TestRunNonexistentApexWithHistoricAssetsIsInformativeOnly(t *testing.T) {
	r := runRecords(context.Background(), recResolver{}, StaticProvider{ProviderName: "s", Names: []string{"a.ginatucchi.com", "b.ginatucchi.com"}})
	want := "El dominio ginatucchi.com ya no tiene registros DNS; los 2 activos proceden de fuentes históricas y pueden no existir hoy."
	if r.Status != "completo" || len(r.Limitations) == 0 || r.Limitations[0] != want {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}

type cancelProvider struct{ cancel context.CancelFunc }

func (cancelProvider) Name() string { return "cancela" }
func (c cancelProvider) Find(context.Context, string) ([]Finding, error) {
	c.cancel()
	return nil, nil
}

func TestRunInterruptedPrevailsOverMissingDomain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := runRecords(ctx, recResolver{}, cancelProvider{cancel})
	if r.Status != "interrumpido" {
		t.Fatalf("status=%s lim=%v", r.Status, r.Limitations)
	}
}
