package i18n

import (
	"sort"
	"strings"
	"sync"
	"testing"
)

func withEnglish(t *testing.T) {
	Set(EN)
	t.Cleanup(func() { Set(ES) })
}

func TestParseAndDetect(t *testing.T) {
	for in, want := range map[string]Lang{"es": ES, "es_ES.UTF-8": ES, "EN": EN, "en-US": EN, "en_GB.UTF-8": EN} {
		if got, ok := Parse(in); !ok || got != want {
			t.Errorf("Parse(%q) = %v %v", in, got, ok)
		}
	}
	if _, ok := Parse("fr_FR"); ok {
		t.Error("an unsupported language must not parse")
	}
	t.Setenv("TYRECON_LANG", "")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "C")
	if Detect() != ES {
		t.Error("without a recognized locale the tool stays in Spanish")
	}
	t.Setenv("LANG", "en_US.UTF-8")
	if Detect() != EN {
		t.Error("LANG=en_US must select English")
	}
	t.Setenv("TYRECON_LANG", "es")
	if Detect() != ES {
		t.Error("TYRECON_LANG wins over the locale")
	}
}

func TestSpanishIsUntouched(t *testing.T) {
	if got := T("Informe de reconocimiento"); got != "Informe de reconocimiento" {
		t.Fatal(got)
	}
}

func TestFormattedTextsAreMatchedByTheirFormat(t *testing.T) {
	withEnglish(t)
	old := catalog
	t.Cleanup(func() { catalog = old; patterns = nil; once = onceReset() })
	catalog = map[string]string{
		"El dominio %s ya no tiene registros DNS; los %d activos proceden de fuentes históricas": "The domain %s no longer has DNS records; the %d assets come from historical sources",
		"El dominio %s ya no tiene registros DNS":                                                "The domain %s has no DNS records",
	}
	patterns, once = nil, onceReset()
	got := T("El dominio ejemplo.com ya no tiene registros DNS; los 12 activos proceden de fuentes históricas")
	if got != "The domain ejemplo.com no longer has DNS records; the 12 assets come from historical sources" {
		t.Fatal(got)
	}
	if got := T("El dominio a.b ya no tiene registros DNS"); got != "The domain a.b has no DNS records" {
		t.Fatal(got)
	}
	if got := T("texto que no está en el catálogo"); got != "texto que no está en el catálogo" {
		t.Fatalf("unknown text must come back unchanged: %q", got)
	}
}

func TestCatalogIsConsistent(t *testing.T) {
	keys := make([]string, 0, len(catalog))
	for k := range catalog {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, es := range keys {
		en := catalog[es]
		if strings.TrimSpace(en) == "" {
			t.Errorf("empty translation for %q", es)
		}
		a, b := verbsOf(es), verbsOf(en)
		if a != b {
			t.Errorf("verbs differ for %q: es %q, en %q", es, a, b)
		}
	}
}

func verbsOf(s string) string {
	var v []string
	for _, m := range verbRE.FindAllStringSubmatch(s, -1) {
		v = append(v, strings.Replace(m[1], "w", "v", 1)) // %w only exists in Errorf; the English side prints with %v
	}
	sort.Strings(v)
	return strings.Join(v, "")
}

func onceReset() sync.Once { return sync.Once{} }

func TestSuffixNoteIsTranslatedAfterAnyDetail(t *testing.T) {
	Set(EN)
	defer Set(ES)
	if got := T("Servicio web en el puerto 8080; contenido TLS no verificado"); got != "Web service on port 8080; unverified TLS content" {
		t.Fatalf("got %q", got)
	}
}
