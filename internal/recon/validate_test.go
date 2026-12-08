package recon

import (
	"context"
	"errors"
	"net"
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
