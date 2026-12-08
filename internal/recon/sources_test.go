package recon

import (
	"strings"
	"testing"
)

func TestKeyedParsersReturnInScopeNames(t *testing.T) {
	got := map[string][]string{}
	for _, d := range keyedDefs {
		var body string
		switch d.label {
		case "VirusTotal":
			body = `{"data":[{"id":"a.example.com"},{"id":"b.example.com"}]}`
		default:
			body = `{"subdomains":["a","b","*"]}`
		}
		got[d.label] = d.parse([]byte(body), "example.com")
	}
	for label, names := range got {
		if len(names) != 2 || names[0] != "a.example.com" {
			t.Fatalf("%s: %v", label, names)
		}
	}
}

func TestKeyedSourcesOnlyWhenKeySet(t *testing.T) {
	t.Setenv("TYRECON_VIRUSTOTAL_KEY", "")
	t.Setenv("TYRECON_CHAOS_KEY", "k")
	t.Setenv("TYRECON_SECURITYTRAILS_KEY", "")
	t.Setenv("TYRECON_SHODAN_KEY", "")
	s := KeyedSources()
	if len(s) != 1 || !strings.Contains(s[0].Name(), "Chaos") {
		t.Fatalf("%v", s)
	}
}

func TestHarvestHostsFromArchivedURLs(t *testing.T) {
	text := "http://www.example.com/a\nhttps://old.api.example.com:8080/x\nhttp://evil.com/?r=www.example.com.evil.com\n"
	got := strings.Join(harvestHosts(text, "example.com"), ",")
	if !strings.Contains(got, "www.example.com") || !strings.Contains(got, "old.api.example.com") {
		t.Fatalf("%s", got)
	}
}
