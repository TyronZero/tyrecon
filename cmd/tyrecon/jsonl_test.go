package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestWriteJSONLOneObjectPerAsset(t *testing.T) {
	r := recon.Result{Assets: []recon.Asset{
		{Name: "a.example.com", Status: "confirmado", IPs: []string{"192.0.2.1"}, Risk: 4, Issues: []recon.Issue{{Severity: "media", Title: "x"}}, Web: []recon.WebCheck{{StatusCode: 503, Title: "down"}}},
		{Name: "b.example.com", Status: "sin_resolucion"},
	}}
	var b bytes.Buffer
	if err := writeJSONL(&b, r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	var first jsonlRow
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &first) != nil || first.HTTP != 503 || first.Issues[0] != "media: x" {
		t.Fatalf("%q", b.String())
	}
}
