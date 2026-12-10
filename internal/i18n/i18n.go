// Package i18n translates the tool's Spanish texts into English at the point where they are shown.
//
// Spanish is the canonical language of the data (results.json, statuses, limitations), so nothing stored
// changes with the language. T takes a Spanish text, either a fixed sentence or an already formatted one
// ("El dominio x.com ya no tiene registros DNS"), and returns it in the active language. Texts that carry
// numbers or names are matched against the catalog's format strings ("El dominio %s ya no tiene...").
package i18n

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type Lang string

const (
	ES Lang = "es"
	EN Lang = "en"
)

var (
	mu       sync.RWMutex
	current  = ES
	patterns []pattern
	once     sync.Once
)

type pattern struct {
	re    *regexp.Regexp
	verbs []byte // verb letter of each capture group, in order
	en    string
	size  int // literal characters of the key: longer (more specific) patterns are tried first
}

// Set chooses the language shown from now on.
func Set(l Lang) {
	mu.Lock()
	current = l
	mu.Unlock()
}

// Current returns the active language.
func Current() Lang {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Parse accepts "es", "en", "es_ES.UTF-8", "en-US" and similar.
func Parse(s string) (Lang, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "es" || strings.HasPrefix(s, "es_") || strings.HasPrefix(s, "es-") || strings.HasPrefix(s, "es."):
		return ES, true
	case s == "en" || strings.HasPrefix(s, "en_") || strings.HasPrefix(s, "en-") || strings.HasPrefix(s, "en."):
		return EN, true
	}
	return "", false
}

// Detect reads TYRECON_LANG, then the usual locale variables. Without a recognized value it returns Spanish,
// the language the tool has always used.
func Detect() Lang {
	for _, v := range []string{"TYRECON_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if l, ok := Parse(os.Getenv(v)); ok {
			return l
		}
	}
	return ES
}

var verbRE = regexp.MustCompile(`%(?:\[\d+\])?[-+# 0]*\d*(?:\.\d+)?([sdvqxXfgtw])`)

func compile() {
	for es, en := range catalog {
		if !strings.Contains(es, "%") {
			continue
		}
		var re strings.Builder
		var verbs []byte
		re.WriteString("^")
		last, size := 0, 0
		for _, m := range verbRE.FindAllStringSubmatchIndex(es, -1) {
			lit := es[last:m[0]]
			size += len(lit)
			re.WriteString(regexp.QuoteMeta(lit))
			v := es[m[2]]
			verbs = append(verbs, v)
			if v == 'd' {
				re.WriteString(`(-?\d+)`)
			} else {
				re.WriteString(`(?s:(.*?))`)
			}
			last = m[1]
		}
		size += len(es) - last
		re.WriteString(regexp.QuoteMeta(es[last:]))
		re.WriteString("$")
		patterns = append(patterns, pattern{regexp.MustCompile(re.String()), verbs, en, size})
	}
	sort.Slice(patterns, func(i, j int) bool { return patterns[i].size > patterns[j].size })
}

// T returns s in the active language. Spanish, or a text the catalog does not know, is returned unchanged.
func T(s string) string {
	if Current() != EN || s == "" {
		return s
	}
	return toEnglish(s)
}

func toEnglish(s string) string { return toEnglishDepth(s, 0) }

// suffixes are notes the engine appends to any detail (so the whole sentence is not in the catalog).
var suffixes = map[string]string{"; contenido TLS no verificado": "; unverified TLS content"}

func toEnglishDepth(s string, depth int) string {
	if en, ok := catalog[s]; ok {
		return en
	}
	for es, en := range suffixes {
		if rest, ok := strings.CutSuffix(s, es); ok && rest != "" {
			return toEnglishDepth(rest, depth) + en
		}
	}
	if depth > 2 {
		return s
	}
	once.Do(compile)
	for _, p := range patterns {
		m := p.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		args := make([]any, len(p.verbs))
		for i, v := range p.verbs {
			if v == 'd' {
				n, _ := strconv.Atoi(m[i+1])
				args[i] = n
			} else if v == 'q' { // the capture still carries its quotes; the English format quotes again
				u, err := strconv.Unquote(m[i+1])
				if err != nil {
					u = m[i+1]
				}
				args[i] = u
			} else {
				args[i] = toEnglishDepth(m[i+1], depth+1) // a captured part may be a Spanish sentence itself
			}
		}
		return fmt.Sprintf(p.en, args...)
	}
	return s
}

// Lines translates a multi-line text one line at a time.
func Lines(s string) string {
	if Current() != EN {
		return s
	}
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		parts[i] = toEnglish(p)
	}
	return strings.Join(parts, "\n")
}
