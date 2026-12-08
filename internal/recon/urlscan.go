package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// URLScan reads names seen in public historical website scans.
type URLScan struct{ Client *http.Client }

func (URLScan) Name() string { return "urlscan.io (escaneos históricos)" }

var safeScanID = regexp.MustCompile(`^[a-zA-Z0-9-]{1,128}$`)

func (p URLScan) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para urlscan")
	}
	client := p.Client
	if client == nil {
		client = &http.Client{}
	}
	safeClient := *client
	if safeClient.Timeout == 0 {
		safeClient.Timeout = 12 * time.Second
	}
	safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Hostname() != "urlscan.io" || len(via) > 3 {
			return errors.New("redirección no autorizada")
		}
		return nil
	}
	const pageSize, maxPages = 100, 5
	var out []Finding
	after := ""
	for page := 0; page < maxPages; page++ {
		rows, last, err := p.page(ctx, &safeClient, domain, pageSize, after)
		for _, row := range rows {
			name, nerr := NormalizeAsset(row.Page.Domain, domain)
			if nerr != nil {
				continue
			}
			ref := "urlscan:search"
			if safeScanID.MatchString(row.Task.UUID) {
				ref = "urlscan:" + row.Task.UUID
			}
			out = append(out, Finding{Name: name, Reference: ref})
		}
		if err != nil {
			return out, err // partial results are kept and reported as such
		}
		if len(rows) < pageSize || last == "" {
			return out, nil
		}
		after = last
	}
	return out, fmt.Errorf("urlscan: histórico truncado a %d páginas de %d resultados", maxPages, pageSize)
}

type urlscanRow struct {
	Page struct {
		Domain string `json:"domain"`
	} `json:"page"`
	Task struct {
		UUID string `json:"uuid"`
	} `json:"task"`
	Sort []json.RawMessage `json:"sort"`
}

// page fetches one result page and returns the search_after cursor for the next.
func (URLScan) page(ctx context.Context, client *http.Client, domain string, size int, after string) ([]urlscanRow, string, error) {
	query := url.Values{"q": {"page.domain:" + domain}, "size": {fmt.Sprint(size)}}
	if after != "" {
		query.Set("search_after", after)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://urlscan.io/api/v1/search/?"+query.Encode(), nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("urlscan HTTP %d", resp.StatusCode)
	}
	const maxBody = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > maxBody {
		return nil, "", errors.New("respuesta urlscan excesiva")
	}
	var data struct {
		Results []urlscanRow `json:"results"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, "", err
	}
	cursor := ""
	if n := len(data.Results); n > 0 {
		var parts []string
		for _, raw := range data.Results[n-1].Sort {
			parts = append(parts, strings.Trim(string(raw), `"`))
		}
		cursor = strings.Join(parts, ",")
	}
	return data.Results, cursor, nil
}
