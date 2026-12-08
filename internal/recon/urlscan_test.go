package recon

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestURLScanFindsOnlyInScopeNames(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "urlscan.io" || req.URL.Scheme != "https" || req.URL.Path != "/api/v1/search/" || req.URL.Query().Get("q") != "page.domain:example.com" {
			t.Fatalf("unexpected URL: %s", req.URL)
		}
		body := `{"results":[{"page":{"domain":"A.Example.com"},"task":{"uuid":"scan-1"}},{"page":{"domain":"x.evil.test"}},{"page":{"domain":"*.example.com"}}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: req}, nil
	})}
	got, err := (URLScan{Client: client}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].Name != "a.example.com" || got[0].Reference != "urlscan:scan-1" {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
}

func TestURLScanRejectsCrossHostRedirect(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.test/"}}, Body: http.NoBody, Request: req}, nil
	})}
	if _, err := (URLScan{Client: client}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("accepted cross-host redirect")
	}
}
