package recon

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOTXCollectsOnlyInScopeHistoricalNames(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "otx.alienvault.com" || req.URL.Path != "/api/v1/indicators/domain/example.com/passive_dns" {
			t.Fatalf("unexpected request: %s", req.URL)
		}
		body := `{"passive_dns":[{"hostname":"A.Example.Com","address":"192.0.2.1"},{"hostname":"x.evil.test"},{"hostname":"*.example.com"}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})}
	findings, err := (OTX{Client: client}).Find(context.Background(), "example.com")
	if err != nil || len(findings) != 1 || findings[0].Name != "a.example.com" {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestOTXRejectsCrossHostRedirect(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.test/"}}, Body: http.NoBody, Request: req}, nil
	})}
	if _, err := (OTX{Client: client}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("accepted cross-host redirect")
	}
}

func TestOTXRejectsOversizedResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := strings.NewReader(strings.Repeat(" ", 8<<20+1))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: make(http.Header), Request: req}, nil
	})}
	if _, err := (OTX{Client: client}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("accepted oversized response")
	}
}
