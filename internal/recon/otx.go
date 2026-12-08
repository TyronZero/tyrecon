package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// OTX reads historical passive DNS names. It does not establish that a host exists now.
type OTX struct{ Client *http.Client }

func (OTX) Name() string { return "AlienVault OTX (DNS histórico)" }

func (p OTX) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para OTX")
	}
	client := p.Client
	if client == nil {
		client = &http.Client{}
	}
	safeClient := *client
	if safeClient.Timeout == 0 {
		safeClient.Timeout = 15 * time.Second
	}
	safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Hostname() != "otx.alienvault.com" || len(via) > 3 {
			return errors.New("redirección no autorizada")
		}
		return nil
	}
	url := "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/passive_dns"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := safeClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OTX HTTP %d", resp.StatusCode)
	}
	const maxBody = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, errors.New("respuesta OTX excesiva")
	}
	var data struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(data.PassiveDNS))
	for _, row := range data.PassiveDNS {
		name, err := NormalizeAsset(row.Hostname, domain)
		if err == nil {
			out = append(out, Finding{Name: name, Reference: "OTX:passive_dns"})
		}
	}
	return out, nil
}
