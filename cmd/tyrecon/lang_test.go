package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/TyronZero/tyrecon/internal/i18n"
)

func TestEarlyLangOrder(t *testing.T) {
	t.Setenv("TYRECON_LANG", "")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "es_ES.UTF-8")
	cfg := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(cfg, []byte("language: en\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := earlyLang([]string{"scan", "x.com"}); err != nil || l != i18n.ES {
		t.Fatalf("locale: %v %v", l, err)
	}
	if l, _ := earlyLang([]string{"--config", cfg, "scan"}); l != i18n.EN {
		t.Fatalf("config file: %v", l)
	}
	if l, _ := earlyLang([]string{"--config=" + cfg, "--lang=es"}); l != i18n.ES {
		t.Fatalf("flag beats config: %v", l)
	}
	if _, err := earlyLang([]string{"--lang", "fr"}); err == nil {
		t.Fatal("an unsupported language must be refused")
	}
}

func TestCtrlLSwitchesLanguageOnEveryScreen(t *testing.T) {
	i18n.Set(i18n.ES)
	t.Cleanup(func() { i18n.Set(i18n.ES) })
	m := fakeTUI("Ana", nil)
	m.w, m.h = 100, 30
	es := m.View()
	m2, _ := m.key(tea.KeyMsg{Type: tea.KeyCtrlL})
	en := m2.(tuiModel).View()
	if i18n.Current() != i18n.EN || es == en || !strings.Contains(en, "Use it only against your own systems") {
		t.Fatalf("ctrl+l did not switch the screen to English:\n%s", en)
	}
	m3, _ := m2.(tuiModel).key(tea.KeyMsg{Type: tea.KeyCtrlL})
	if i18n.Current() != i18n.ES || m3.(tuiModel).View() != es {
		t.Fatal("a second ctrl+l must return to Spanish")
	}
}
