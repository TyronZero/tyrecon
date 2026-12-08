package recon

import (
	"context"
	"net"
	"testing"
)

func TestDNSGuessKeepsResolvedNamesAndExcludesWildcard(t *testing.T) {
	resolver := fakeResolver{values: map[string][]net.IP{
		"api.example.com": {net.ParseIP("192.0.2.10")},
		"www.example.com": {net.ParseIP("192.0.2.20")},
	}, wildcard: []net.IP{net.ParseIP("192.0.2.20")}}
	got, err := (DNSGuess{Labels: []string{"api", "www", "-invalid"}, Resolver: resolver}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].Name != "api.example.com" {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
}

func TestDNSGuessRejectsLargeWordlist(t *testing.T) {
	labels := make([]string, maxGuessLabels+1)
	for i := range labels {
		labels[i] = "api"
	}
	if _, err := (DNSGuess{Labels: labels, Resolver: fakeResolver{}}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("accepted excessive DNS queries")
	}
}

func TestDNSGuessExcludesRotatingWildcard(t *testing.T) {
	calls := 0
	res := rotatingResolver{&calls, map[string][]net.IP{"www.example.com": {net.ParseIP("192.0.2.3")}, "api.example.com": {net.ParseIP("198.51.100.7")}}}
	got, err := (DNSGuess{Labels: []string{"www", "api"}, Resolver: res}).Find(context.Background(), "example.com")
	if err != nil || len(got) != 1 || got[0].Name != "api.example.com" {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
}

func TestDNSGuessAbortsWhenControlFails(t *testing.T) {
	if _, err := (DNSGuess{Labels: []string{"www"}, Resolver: controlFailsResolver{}}).Find(context.Background(), "example.com"); err == nil {
		t.Fatal("expected control error")
	}
}
