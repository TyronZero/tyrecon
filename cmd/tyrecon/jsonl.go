package main

import (
	"encoding/json"
	"io"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

type jsonlRow struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	IPs      []string `json:"ips,omitempty"`
	HTTP     int      `json:"http,omitempty"`
	Title    string   `json:"title,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Risk     int      `json:"risk,omitempty"`
	Issues   []string `json:"issues,omitempty"`
}

// writeJSONL prints one JSON object per asset, ready to pipe into other tools.
func writeJSONL(w io.Writer, r recon.Result) error {
	enc := json.NewEncoder(w)
	for _, a := range r.Assets {
		row := jsonlRow{Name: a.Name, Status: a.Status, IPs: a.IPs, Provider: a.Provider, Risk: a.Risk}
		if wc, ok := recon.PrimaryWeb(a.Web); ok {
			row.HTTP, row.Title = wc.StatusCode, wc.Title
		}
		for _, i := range a.Issues {
			row.Issues = append(row.Issues, i.Severity+": "+i.Title)
		}
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return nil
}
