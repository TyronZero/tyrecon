package recon

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
)

// ctlResolver answers asset names with assetIP and runs ctl for the random control names (16 hex digits).
type ctlResolver struct {
	mu      sync.Mutex
	tries   map[string]int
	total   int
	assetIP func(name string) []net.IP
	ctl     func(attempt int) ([]net.IP, error)
	rescue  []string
}

func (c *ctlResolver) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	c.mu.Lock()
	c.total++
	label := strings.SplitN(name, ".", 2)[0]
	isCtl := len(label) == 16
	var n int
	if isCtl {
		if c.tries == nil {
			c.tries = map[string]int{}
		}
		c.tries[name]++
		n = c.tries[name]
	}
	c.mu.Unlock()
	if isCtl {
		return c.ctl(n)
	}
	return c.assetIP(name), nil
}
func (c *ctlResolver) rescueServers() []string { return c.rescue }

var (
	timeoutErrDNS = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	nxdomain      = &net.DNSError{Err: "no such host", IsNotFound: true}
)

func ctlAssets() *Result {
	return &Result{Domain: "example.com", Status: "completo", Assets: []Asset{
		{Name: "ok1.example.com", Status: "candidato"}, {Name: "nx2.example.com", Status: "candidato"}, {Name: "ok3.example.com", Status: "candidato"}}}
}

func sysIP(string) []net.IP { return []net.IP{net.ParseIP("198.51.100.1")} }

func hasLimit(r *Result, sub string) bool {
	for _, l := range r.Limitations {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func TestWildcardControlSlowFirstAnswerIsRetriedWithoutRescueOrNotice(t *testing.T) {
	c := &ctlResolver{assetIP: sysIP, rescue: []string{"127.0.0.1:1"}, ctl: func(n int) ([]net.IP, error) {
		if n == 1 {
			return nil, timeoutErrDNS // the ISP resolver is slow on uncached names
		}
		return nil, nxdomain
	}}
	r := ctlAssets()
	validateDNS(context.Background(), r, c, 2, 1000, nil)
	for _, a := range r.Assets {
		if a.Status != "confirmado" {
			t.Fatalf("%s: %s", a.Name, a.Status)
		}
	}
	if hasLimit(r, "control wildcard") || hasLimit(r, "resolvedores públicos") || r.Status != "completo" {
		t.Fatalf("%s %v", r.Status, r.Limitations)
	}
}

func TestWildcardControlCleanNXDOMAINIsNotRetried(t *testing.T) {
	c := &ctlResolver{assetIP: sysIP, ctl: func(int) ([]net.IP, error) { return nil, nxdomain }}
	r := ctlAssets()
	validateDNS(context.Background(), r, c, 2, 1000, nil)
	if c.total != 3+len(r.Assets) {
		t.Fatalf("consultas=%d, esperadas %d (control sin reintentos)", c.total, 3+len(r.Assets))
	}
	for n, k := range c.tries {
		if k != 1 {
			t.Fatalf("%s consultado %d veces", n, k)
		}
	}
}

func TestWildcardControlPersistentErrorStopsAfterThreeAttempts(t *testing.T) {
	c := &ctlResolver{assetIP: sysIP, ctl: func(int) ([]net.IP, error) { return nil, timeoutErrDNS }}
	if _, err := wildcardControl(context.Background(), c, "example.com", 1e6); err == nil || c.total != 3 {
		t.Fatalf("err=%v intentos=%d", err, c.total)
	}
}

func TestWildcardControlRealWildcardIsStillDetectedAfterRetry(t *testing.T) {
	wild := []net.IP{net.ParseIP("192.0.2.7")}
	c := &ctlResolver{ctl: func(n int) ([]net.IP, error) {
		if n == 1 {
			return nil, timeoutErrDNS
		}
		return wild, nil
	}, assetIP: func(name string) []net.IP {
		if name == "real.example.com" {
			return []net.IP{net.ParseIP("203.0.113.5")}
		}
		return wild
	}}
	r := &Result{Domain: "example.com", Status: "completo", Assets: []Asset{{Name: "real.example.com", Status: "candidato"}, {Name: "w.example.com", Status: "candidato"}}}
	validateDNS(context.Background(), r, c, 2, 1000, nil)
	if r.Assets[0].Status != "confirmado" || r.Assets[1].Status != "wildcard" {
		t.Fatalf("%+v", r.Assets)
	}
}

func TestWildcardControlLostSystemWideUsesPublicControlAndRescue(t *testing.T) {
	c := &ctlResolver{assetIP: sysIP, rescue: []string{okOnlyDNS(t)}, ctl: func(int) ([]net.IP, error) { return nil, timeoutErrDNS }}
	r := ctlAssets()
	validateDNS(context.Background(), r, c, 2, 1000, nil)
	for _, a := range r.Assets {
		switch {
		case strings.HasPrefix(a.Name, "ok"):
			last := a.Evidence[len(a.Evidence)-1].Reference
			if a.Status != "confirmado" || !strings.Contains(last, "vía resolvedor público") || a.IPs[0] != "192.0.2.9" {
				t.Fatalf("%+v", a)
			}
		default: // a public NXDOMAIN does not override: still unchecked, never confirmed
			if a.Status != "no_comprobado" {
				t.Fatalf("%+v", a)
			}
		}
	}
	if hasLimit(r, "No se pudo establecer control wildcard") || !hasLimit(r, "se estableció con resolvedores públicos") {
		t.Fatalf("%v", r.Limitations)
	}
	for _, l := range r.Limitations {
		if l == "" {
			t.Fatal("limitación vacía")
		}
	}
}

func TestWildcardControlLostWithoutRescueKeepsNoComprobadoAndNotice(t *testing.T) {
	c := &ctlResolver{assetIP: sysIP, ctl: func(int) ([]net.IP, error) { return nil, timeoutErrDNS }} // --dns: no rescue servers
	r := ctlAssets()
	validateDNS(context.Background(), r, c, 2, 1000, nil)
	for _, a := range r.Assets {
		if a.Status != "no_comprobado" {
			t.Fatalf("%+v", a)
		}
	}
	if !hasLimit(r, "No se pudo establecer control wildcard") {
		t.Fatalf("%v", r.Limitations)
	}
}
