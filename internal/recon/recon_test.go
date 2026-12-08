package recon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeRejectsOutOfScopeAndInvalidNames(t *testing.T) {
	root, err := NormalizeDomain("EXAMPLE.COM.")
	if err != nil || root != "example.com" {
		t.Fatalf("root=%q error=%v", root, err)
	}
	for _, name := range []string{"badexample.com", "x.example.com.evil", "-x.example.com", "http://example.com", "*.example.com"} {
		if _, err := NormalizeAsset(name, root); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	got, err := NormalizeAsset("BÜCHER.Example.Com.", root)
	if err != nil || got != "xn--bcher-kva.example.com" {
		t.Fatalf("IDN=%q error=%v", got, err)
	}
}

func TestCRTSHRejectsRedirectToOtherHost(t *testing.T) {
	hit := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true; w.WriteHeader(200) }))
	defer server.Close()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "crt.sh" {
			return http.DefaultTransport.RoundTrip(req)
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{server.URL}}, Body: http.NoBody, Request: req}, nil
	})}
	_, err := (CRTSH{Client: client}).Find(context.Background(), "example.com")
	if err == nil || hit {
		t.Fatalf("redirect followed: error=%v hit=%v", err, hit)
	}
}

func TestCRTSHRejectsOversizedResponseAfterValidJSON(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := "[]" + strings.Repeat(" ", 8<<20)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})}
	if _, err := (CRTSH{Client: client}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("accepted oversized crt.sh response")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInventoryCorrelatesSourcesWithoutClaimingDNS(t *testing.T) {
	a := NewInventory("example.com")
	a.Add("A.Example.com", "inventory:a", "line:1")
	a.Add("a.example.com", "inventory:b", "line:2")
	a.Add("other.test", "inventory:a", "line:3")
	got := a.Assets()
	if len(got) != 1 {
		t.Fatalf("assets=%d", len(got))
	}
	if got[0].Name != "a.example.com" || got[0].Status != "candidato" || len(got[0].Sources) != 2 || len(got[0].Evidence) != 2 {
		t.Fatalf("asset=%+v", got[0])
	}
}

func BenchmarkInventoryDeduplication(b *testing.B) {
	for i := 0; i < b.N; i++ {
		inv := NewInventory("example.com")
		for j := 0; j < 1000; j++ {
			inv.Add("www.example.com", "fixture", "line")
		}
		_ = inv.Assets()
	}
}

func TestRunRecordsPartialProviderFailure(t *testing.T) {
	p := StaticProvider{ProviderName: "ok", Names: []string{"a.example.com"}}
	bad := StaticProvider{ProviderName: "bad", Err: context.DeadlineExceeded}
	result := Run(context.Background(), "example.com", "inventory", []Provider{p, bad})
	if result.Status != "completo con avisos" || len(result.Assets) != 1 || len(result.Coverage) != 2 {
		t.Fatalf("result=%+v", result)
	}
	if !strings.Contains(strings.Join(result.Limitations, " "), "bad") {
		t.Fatal("missing provider limitation")
	}
}

func TestRunRecordsBuildRevisionWhenAvailable(t *testing.T) {
	r := Run(context.Background(), "example.com", "inventory", nil)
	if r.BuildCommit == "" {
		t.Fatal("missing build commit field")
	}
}

func TestRunRecordsOriginalCreator(t *testing.T) {
	r := Run(context.Background(), "example.com", "inventory", nil)
	if r.Creator != "TyZero" {
		t.Fatalf("creator=%q", r.Creator)
	}
}

func TestRunIsPartialWhenEverySourceFails(t *testing.T) {
	bad := StaticProvider{ProviderName: "bad", Err: context.DeadlineExceeded}
	if r := Run(context.Background(), "example.com", "inventory", []Provider{bad}); r.Status != "parcial" {
		t.Fatalf("status=%s", r.Status)
	}
}
