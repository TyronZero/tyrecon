package recon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func textResp(req *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Request: req, Body: io.NopCloser(strings.NewReader(body))}
}

func TestCertSpotterPaginatesAndKeepsOnlyInScopeNames(t *testing.T) {
	var afters []string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		after := req.URL.Query().Get("after")
		afters = append(afters, after)
		switch after {
		case "":
			return textResp(req, 200, `[{"id":"1","dns_names":["*.example.com","a.example.com","evil.other.test"]}]`), nil
		case "1":
			return textResp(req, 200, `[{"id":"2","dns_names":["B.example.com"]}]`), nil
		}
		return textResp(req, 200, `[]`), nil
	})}
	got, err := (CertSpotter{Client: client}).Find(context.Background(), "example.com")
	names := map[string]bool{}
	for _, f := range got {
		names[f.Name] = true
	}
	if err != nil || !names["a.example.com"] || !names["b.example.com"] || names["evil.other.test"] || len(afters) != 3 {
		t.Fatalf("got=%+v err=%v afters=%v", got, err, afters)
	}
}

func TestCertSpotterRateLimitKeepsEarlierPages(t *testing.T) {
	n := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if n++; n == 1 {
			return textResp(req, 200, `[{"id":"1","dns_names":["a.example.com"]}]`), nil
		}
		return textResp(req, 429, ""), nil
	})}
	got, err := (CertSpotter{Client: client}).Find(context.Background(), "example.com")
	if len(got) != 1 || err == nil {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestHackerTargetParsesLinesAndReportsQuota(t *testing.T) {
	ok := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return textResp(req, 200, "example.com,1.2.3.4\nwww.example.com,1.2.3.4\nx.other.test,9.9.9.9\n"), nil
	})}
	got, err := (HackerTarget{Client: ok}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].Name != "www.example.com" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	quota := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return textResp(req, 200, "API count exceeded - Increase Quota with Membership"), nil
	})}
	if _, err := (HackerTarget{Client: quota}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("quota message treated as data")
	}
}

type fakeRecords struct{}

func (fakeRecords) LookupMX(context.Context, string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com."}, {Host: "aspmx.l.google.com."}}, nil
}
func (fakeRecords) LookupNS(context.Context, string) ([]*net.NS, error) {
	return []*net.NS{{Host: "ns1.example.com."}}, nil
}
func (fakeRecords) LookupTXT(context.Context, string) ([]string, error) {
	return []string{"v=spf1 include:_spf.example.com a:relay.example.com include:_spf.google.com -all", "other=txt"}, nil
}

func TestDNSRecordsKeepsInScopeMXNSAndSPFNames(t *testing.T) {
	got, err := (DNSRecords{Resolver: fakeRecords{}}).Find(context.Background(), "example.com")
	names := map[string]bool{}
	for _, f := range got {
		names[f.Name] = true
	}
	for _, want := range []string{"mail.example.com", "ns1.example.com", "relay.example.com"} {
		if !names[want] {
			t.Errorf("missing %s in %v", want, names)
		}
	}
	if err != nil || len(got) != 3 { // _spf is a TXT-only label, not a host: rejected by the normalizer
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestWordlistIsLargeValidAndUnique(t *testing.T) {
	if len(CommonDNSLabels) < 1000 || len(CommonDNSLabels) > maxGuessLabels {
		t.Fatalf("wordlist size=%d", len(CommonDNSLabels))
	}
	seen := map[string]bool{}
	for _, l := range CommonDNSLabels {
		if seen[l] {
			t.Fatalf("duplicate %q", l)
		}
		seen[l] = true
		if n, err := NormalizeAsset(l+".example.com", "example.com"); err != nil || n != l+".example.com" {
			t.Fatalf("invalid label %q", l)
		}
	}
}

func TestDNSGuessUsesEmbeddedWordlistConcurrently(t *testing.T) {
	res := mapResolver{"api.example.com": {net.ParseIP("192.0.2.1")}, "vpn.example.com": {net.ParseIP("192.0.2.2")}}
	got, err := (DNSGuess{Resolver: res, QPS: -1}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 2 || got[0].Name > got[1].Name {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestURLScanPaginatesWithSearchAfterCursor(t *testing.T) {
	var cursors []string
	page := func(n int, prefix string) string {
		var rows []string
		for i := 0; i < n; i++ {
			rows = append(rows, `{"page":{"domain":"`+prefix+`.example.com"},"task":{"uuid":"u-1"},"sort":[1700000000,"id-`+prefix+`"]}`)
		}
		return `{"results":[` + strings.Join(rows, ",") + `]}`
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		c := req.URL.Query().Get("search_after")
		cursors = append(cursors, c)
		if c == "" {
			return textResp(req, 200, page(100, "one")), nil
		}
		return textResp(req, 200, page(3, "two")), nil
	})}
	got, err := (URLScan{Client: client}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 103 || len(cursors) != 2 || cursors[1] != "1700000000,id-one" {
		t.Fatalf("n=%d err=%v cursors=%v", len(got), err, cursors)
	}
}

func TestURLScanRateLimitOnLaterPageKeepsEarlierResults(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls++; calls == 1 {
			var rows []string
			for i := 0; i < 100; i++ {
				rows = append(rows, `{"page":{"domain":"a.example.com"},"task":{"uuid":"u"},"sort":[1,"x"]}`)
			}
			return textResp(req, 200, `{"results":[`+strings.Join(rows, ",")+`]}`), nil
		}
		return textResp(req, 429, ""), nil
	})}
	got, err := (URLScan{Client: client}).Find(context.Background(), "example.com")
	if len(got) != 100 || err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("n=%d err=%v", len(got), err)
	}
}

func TestInventoryDedupesEvidenceAndCountsOnlyNewSources(t *testing.T) {
	inv := NewInventory("example.com")
	if !inv.Add("www.example.com", "s1", "r1") || inv.Add("www.example.com", "s1", "r1") || inv.Add("www.example.com", "s1", "r2") {
		t.Fatal("same-source repeats counted as new")
	}
	if !inv.Add("www.example.com", "s2", "r1") {
		t.Fatal("new source not counted")
	}
	a := inv.Assets()[0]
	if len(a.Evidence) != 3 || len(a.Sources) != 2 {
		t.Fatalf("asset=%+v", a)
	}
}

func TestInventoryFileNameDoesNotLeakLocalPath(t *testing.T) {
	if n := (InventoryFile{Path: "/home/user/secret-dir/inv.txt"}).Name(); strings.Contains(n, "secret-dir") {
		t.Fatalf("name leaks path: %s", n)
	}
}

var _ = errors.New
