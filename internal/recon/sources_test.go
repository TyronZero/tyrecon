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

func TestHarvestHostsDecodesUnicodeEscapes(t *testing.T) {
	cases := map[string]string{
		`"\u002fapi.example.com"`:                "api.example.com", // slash
		`https\u003a\u002f\u002fweb.example.com`: "web.example.com", // colon
		`\u0041.example.com`:                     "a.example.com",   // letter
		`\u0025\u0032fx.example.com`:             "x.example.com",   // %2f built from escapes: one pass, then %XX
		`\uZZZZapi.example.com`:                  "uzzzzapi.example.com",
		`\u2215api.example.com`:                  "api.example.com", // non-ASCII is a separator: no "u2215api" candidate
		`x\u00e9.example.com`:                    "",
		`\u0000\u001fa.example.com`:              "a.example.com", // control characters are not decoded
	}
	for in, want := range cases {
		if got := strings.Join(harvestHosts(in, "example.com"), ","); got != want {
			t.Errorf("%q -> %q, quería %q", in, got, want)
		}
	}
}

func TestHarvestHostsDecodesPercentEncoding(t *testing.T) {
	cases := map[string]string{
		"?next=%2Fadmin.example.com%2Fp":   "admin.example.com",
		"?next=%252Fadmin.example.com%2Fp": "admin.example.com",
		"a%2Eb.example.com":                "a.b.example.com",
		`"\u002fapi.example.com"`:          "api.example.com",
		`\u002Fapi.example.com\u002fx`:     "api.example.com",
		"%zz %2":                           "",
	}
	for in, want := range cases {
		if got := strings.Join(harvestHosts(in, "example.com"), ","); got != want {
			t.Errorf("%q -> %q, quería %q", in, got, want)
		}
	}
}
