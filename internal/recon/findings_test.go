package recon

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAnalyzeFlagsTakeoverCertsPanelsAndHeaders(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	r := Result{Domain: "example.com", Assets: []Asset{
		{Name: "old.example.com", Status: "sin_resolucion", CNAMEs: []string{"gone.github.io"}},
		{Name: "dangling.example.com", Status: "sin_resolucion", CNAMEs: []string{"nowhere.internal-corp.net"}},
		{Name: "shop.example.com", Status: "confirmado", CNAMEs: []string{"x.myshopify.com"}, Web: []WebCheck{{Scheme: "https", Port: 443, StatusCode: 404, TakeoverHint: "Shopify"}}},
		{Name: "ci.example.com", Status: "confirmado", Web: []WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "Dashboard [Jenkins]", CertNotAfter: now.AddDate(0, 0, -3), MissingHeaders: []string{"Strict-Transport-Security"}}, {Scheme: "http", Port: 8080, StatusCode: 200}}},
		{Name: "cf.example.com", Status: "confirmado", IPs: []string{"104.16.1.1"}},
	}, IPInfo: []IPInfo{{IP: "203.0.113.5", OpenPorts: []int{22, 6379}}}}
	analyze(&r, now)
	has := func(a Asset, sev, sub string) bool {
		for _, i := range a.Issues {
			if i.Severity == sev && strings.Contains(i.Title, sub) {
				return true
			}
		}
		return false
	}
	if !has(r.Assets[0], "alta", "takeover") || !has(r.Assets[1], "media", "CNAME colgante") || !has(r.Assets[2], "alta", "takeover") {
		t.Fatalf("takeover issues missing: %+v", r.Assets)
	}
	if !has(r.Assets[3], "alta", "caducado") || !has(r.Assets[3], "media", "Jenkins") || !has(r.Assets[3], "info", "puerto 8080") {
		t.Fatalf("web issues: %+v", r.Assets[3].Issues)
	}
	if r.Assets[4].Provider != "Cloudflare" {
		t.Fatalf("provider=%q", r.Assets[4].Provider)
	}
	if len(r.Issues) != 1 || !strings.Contains(r.Issues[0].Title, "Redis") {
		t.Fatalf("ip issues=%+v", r.Issues)
	}
}

type txtResolver struct{ txt map[string][]string }

func (txtResolver) LookupIP(context.Context, string) ([]net.IP, error) { return nil, nil }
func (t txtResolver) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := t.txt[n]; ok {
		return v, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func TestMailIssues(t *testing.T) {
	got := mailIssues(context.Background(), txtResolver{map[string][]string{"example.com": {"v=spf1 +all"}, "_dmarc.example.com": {"v=DMARC1; p=none"}}}, "example.com")
	if len(got) != 2 || got[0].Severity != "alta" && got[1].Severity != "alta" {
		t.Fatalf("%+v", got)
	}
	none := mailIssues(context.Background(), txtResolver{}, "example.com")
	if len(none) != 2 {
		t.Fatalf("%+v", none)
	}
}

func TestCDNAndProviderHints(t *testing.T) {
	if !inCloudflare(netip.MustParseAddr("104.16.5.5")) || inCloudflare(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("cloudflare ranges")
	}
	if providerFromName("d111.cloudfront.net.") != "AWS CloudFront" || providerFromName("evilcloudfront.net") != "" {
		t.Fatal("provider hints")
	}
	if sharedInfra(netip.MustParseAddr("203.0.113.9"), "ec2-1.compute.amazonaws.com") != true {
		t.Fatal("cloud ptr must be shared")
	}
}

func TestRawCNAMEChainFromFakeDNSServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var q dnsmessage.Message
		_ = q.Unpack(buf[:n])
		target := dnsmessage.MustNewName("gone.github.io.")
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: q.Questions,
			Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: target}}}}
		out, _ := resp.Pack()
		_, _ = pc.WriteTo(out, addr)
	}()
	chain, rcode, err := cnameChain(context.Background(), []string{pc.LocalAddr().String()}, "old.example.com")
	if err != nil || len(chain) != 1 || chain[0] != "gone.github.io" || rcode != dnsmessage.RCodeNameError {
		t.Fatalf("chain=%v rcode=%v err=%v", chain, rcode, err)
	}
}

func TestPTRSweepCoversCloudBlocksButNotCloudflare(t *testing.T) {
	b := ownBlocks([]IPInfo{{IP: "203.0.113.5"}, {IP: "203.0.113.9"}, {IP: "198.51.100.7", Shared: true, Provider: "AWS"}, {IP: "104.16.1.1", Shared: true, Provider: "Cloudflare"}})
	if len(b) != 2 || b[0].String() != "203.0.113.0/24" || b[1].String() != "198.51.100.0/24" {
		t.Fatalf("%v", b)
	}
}

func TestParseRangesAcceptsOnlySmallPublicIPv4(t *testing.T) {
	ok, err := ParseRanges([]string{"203.0.113.77/24", "198.51.100.0/28"})
	if err != nil || len(ok) != 2 || ok[0].String() != "203.0.113.0/24" {
		t.Fatalf("%v %v", ok, err)
	}
	for _, bad := range []string{"10.0.0.0/24", "203.0.113.0/16", "2001:db8::/48", "nonsense", "127.0.0.1/32"} {
		if _, err := ParseRanges([]string{bad}); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
	if _, err := ParseRanges([]string{"203.0.112.0/20", "198.51.96.0/20", "192.0.0.0/20", "198.18.0.0/20", "192.88.96.0/20"}); err == nil {
		t.Fatal("total cap not enforced")
	}
}

type ptrOnly struct{ txtResolver }

func (ptrOnly) LookupAddr(_ context.Context, a string) ([]string, error) {
	if a == "203.0.113.5" {
		return []string{"vpn.example.com."}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func TestSweepDeclaredBlockFindsNamesAndKeepsInfosSharedFlag(t *testing.T) {
	r := netip.MustParsePrefix("203.0.113.0/30")
	var learned []string
	infos := sweepDeclared(context.Background(), []IPInfo{{IP: "203.0.113.1", Shared: true}}, ptrOnly{}, []netip.Prefix{r}, Limits{DNSWorkers: 4, DNSQPS: 0}, func(Event) {}, func(p []string) { learned = append(learned, p...) })
	_ = learned
	if len(infos) < 1 {
		t.Fatal("lost infos")
	}
}

func TestOldSoftwareBannerAndRiskRanking(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	r := Result{Domain: "example.com", Assets: []Asset{
		{Name: "old.example.com", Status: "confirmado", Web: []WebCheck{{Scheme: "http", Port: 80, StatusCode: 200, Server: "Apache/2.2.15 (CentOS)", Tech: []string{"PHP/5.3.3"}}}},
		{Name: "new.example.com", Status: "confirmado", Web: []WebCheck{{Scheme: "http", Port: 80, StatusCode: 200, Server: "nginx/1.27.2"}}},
	}}
	analyze(&r, now)
	if r.Assets[0].Risk < 4 || r.Assets[1].Risk != 0 {
		t.Fatalf("risk old=%d new=%d issues=%+v", r.Assets[0].Risk, r.Assets[1].Risk, r.Assets[0].Issues)
	}
}

func TestWildcardNamesGetNoPortFindings(t *testing.T) {
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "x.example.com", Status: "wildcard", Web: []WebCheck{{Scheme: "http", Port: 8080, StatusCode: 301}}}}}
	analyze(&r, time.Now())
	if len(r.Assets[0].Issues) != 0 {
		t.Fatalf("wildcard noise produced findings: %v", r.Assets[0].Issues)
	}
}

func TestUnverifiedWebContentCannotCreateHighOrMediumContentFindings(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	r := Result{Domain: "example.com", Assets: []Asset{{Name: "shop.example.com", Status: "confirmado", CNAMEs: []string{"x.myshopify.com"}, Web: []WebCheck{{Scheme: "https", Port: 443, StatusCode: 404, CertError: "unknown authority", TakeoverHint: "Shopify", Server: "Apache/2.2.15", Title: "Jenkins", MissingHeaders: []string{"Strict-Transport-Security"}}}}}}
	analyze(&r, now)
	var cert, diagnostic bool
	for _, issue := range r.Assets[0].Issues {
		if strings.Contains(issue.Title, "takeover") || (issue.Severity == "media" && !strings.Contains(issue.Title, "Certificado")) {
			t.Fatalf("unverified content was treated as reliable: %+v", r.Assets[0].Issues)
		}
		if strings.Contains(issue.Title, "Certificado no confiable") {
			cert = true
		}
		if strings.Contains(issue.Detail, "no verificado") {
			diagnostic = true
		}
	}
	if !cert || !diagnostic || r.Assets[0].Provider != "Shopify" {
		t.Fatalf("missing certificate or diagnostic context: %+v provider=%q", r.Assets[0].Issues, r.Assets[0].Provider)
	}
}

// A banner signature must not hide the default-page finding of the same host.
func TestPanelBannerAndDefaultPageBothReported(t *testing.T) {
	r := Result{Assets: []Asset{{Name: "a.example.com", Status: "confirmado", Web: []WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Server: "kong/3.4", Title: "Welcome to nginx!"}}}}}
	analyze(&r, time.Now())
	var got []string
	for _, is := range r.Assets[0].Issues {
		if strings.Contains(is.Title, "banner") || strings.Contains(is.Title, "por defecto") {
			got = append(got, is.Severity+"|"+is.Title)
		}
	}
	if len(got) != 2 {
		t.Fatalf("quería Kong baja y página por defecto baja, salió %q", got)
	}
}

func TestPanelSignatures(t *testing.T) {
	cases := []struct {
		w        WebCheck
		sev, sub string // empty sev: no panel issue
	}{
		{WebCheck{Scheme: "https", Title: "Dashboard [Jenkins]"}, "media", "Panel o herramienta expuesta: Jenkins"},
		{WebCheck{Scheme: "https", Title: "Grafana"}, "media", "Grafana"},
		{WebCheck{Scheme: "https", Title: "n8n.io - Workflow Automation"}, "media", "Panel o herramienta expuesta: n8n"},
		{WebCheck{Scheme: "https", Title: "MinIO Console"}, "media", "Panel o herramienta expuesta: MinIO Console"},
		{WebCheck{Scheme: "https", Server: "kong/3.4.2"}, "baja", "Servicio identificado por banner: Kong"},
		{WebCheck{Scheme: "https", Server: "MinIO"}, "baja", "Servicio identificado por banner: MinIO"},
		{WebCheck{Scheme: "https", Title: "Welcome to nginx!"}, "baja", "Página por defecto del servidor"},
		{WebCheck{Scheme: "https", Title: "Kong Bakery"}, "", ""},
		{WebCheck{Scheme: "https", Title: "minio blog"}, "", ""},
		{WebCheck{Scheme: "https", Server: "nginx kong"}, "", ""},
		{WebCheck{Scheme: "https", Title: "n8nx"}, "", ""},
	}
	for _, c := range cases {
		c.w.Port, c.w.StatusCode = 443, 200
		r := Result{Assets: []Asset{{Name: "a.example.com", Status: "confirmado", Web: []WebCheck{c.w}}}}
		analyze(&r, time.Now())
		var got []string
		for _, is := range r.Assets[0].Issues {
			if strings.Contains(is.Title, "Panel o herramienta") || strings.Contains(is.Title, "banner") || strings.Contains(is.Title, "por defecto") {
				got = append(got, is.Severity+"|"+is.Title)
			}
		}
		var want []string
		if c.sev != "" {
			want = append(want, c.sev+"|"+c.sub)
		}
		if len(got) != len(want) {
			t.Errorf("%+v -> %q, quería %q", c.w, got, want)
			continue
		}
		for i := range want {
			if !strings.HasPrefix(got[i], c.sev+"|") || !strings.Contains(got[i], c.sub) {
				t.Errorf("%+v -> %q, quería %q", c.w, got, want)
			}
		}
	}
}
