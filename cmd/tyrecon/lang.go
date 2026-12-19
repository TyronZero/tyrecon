package main

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/tyzero-security/tyrecon/internal/i18n"
)

// earlyLang picks the language before the command tree is built, because help texts are part of it.
// Order: --lang, then `language:` in the --config file, then TYRECON_LANG and the locale, then Spanish.
func earlyLang(args []string) (i18n.Lang, error) {
	flagVal, cfgPath := "", ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			i = len(args)
		case a == "--lang" && i+1 < len(args):
			flagVal = args[i+1]
			i++
		case strings.HasPrefix(a, "--lang="):
			flagVal = strings.TrimPrefix(a, "--lang=")
		case a == "--config" && i+1 < len(args):
			cfgPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		}
	}
	if flagVal != "" {
		l, ok := i18n.Parse(flagVal)
		if !ok {
			return i18n.Detect(), fmt.Errorf("idioma no admitido %q: use es o en", flagVal)
		}
		return l, nil
	}
	if cfgPath != "" {
		if b, err := os.ReadFile(cfgPath); err == nil {
			var c struct {
				Language string `yaml:"language"`
			}
			if yaml.Unmarshal(b, &c) == nil {
				if l, ok := i18n.Parse(c.Language); ok {
					return l, nil
				}
			}
		}
	}
	return i18n.Detect(), nil
}

// toggleLanguage switches between Spanish and English for the rest of the session.
func toggleLanguage() {
	if i18n.Current() == i18n.EN {
		i18n.Set(i18n.ES)
		return
	}
	i18n.Set(i18n.EN)
}
