package recon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type InventoryFile struct{ Path string }

func (p InventoryFile) Name() string { return "inventario:" + filepath.Base(p.Path) }
func (p InventoryFile) Find(ctx context.Context, _ string) ([]Finding, error) {
	f, e := os.Open(p.Path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1024*1024)
	var out []Finding
	for n := 1; s.Scan(); n++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, Finding{line, fmt.Sprintf("línea:%d", n)})
	}
	return out, s.Err()
}

type CRTSH struct{ Client *http.Client }

func (p CRTSH) Name() string { return "crt.sh (histórico CT)" }
func (p CRTSH) Find(ctx context.Context, domain string) ([]Finding, error) {
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second} // crt.sh is slow under load
	}
	safeClient := *client
	safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Hostname() != "crt.sh" || len(via) > 3 {
			return errors.New("redirección no autorizada")
		}
		return nil
	}
	body, e := withSourceRetry(ctx, func() ([]byte, error) {
		req, e := http.NewRequestWithContext(ctx, "GET", "https://crt.sh/?q=%25."+domain+"&output=json", nil)
		if e != nil {
			return nil, e
		}
		resp, e := safeClient.Do(req)
		if e != nil {
			return nil, e
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, &httpStatusError{fmt.Sprintf("HTTP %d", resp.StatusCode), resp.StatusCode}
		}
		const maxBody = 8 << 20
		body, e := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		if e != nil {
			return nil, e
		}
		if len(body) > maxBody {
			return nil, errors.New("respuesta excesiva")
		}
		return body, nil
	})
	if e != nil {
		return nil, e
	}
	var rows []struct {
		Name string `json:"name_value"`
		ID   int64  `json:"id"`
	}
	if e = json.Unmarshal(body, &rows); e != nil {
		return nil, e
	}
	if len(rows) > 100000 {
		return nil, errors.New("respuesta excesiva")
	}
	var out []Finding
	for _, row := range rows {
		for _, name := range strings.Split(row.Name, "\n") {
			if name, ok := scopedName(name, domain); ok {
				out = append(out, Finding{name, fmt.Sprintf("crt.sh:id:%d", row.ID)})
			}
		}
	}
	return out, nil
}
