package recon

import (
	_ "embed"
	"net/netip"
	"strings"
)

//go:embed cloudflare_ips.txt
var cloudflareRaw string

var cloudflareNets = parsePrefixes(cloudflareRaw)

func parsePrefixes(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Fields(raw) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// providerHints maps a CNAME or reverse-DNS suffix to the hosting provider it reveals.
// Known limit: only names that identify a CDN or platform; extend as new ones matter.
var providerHints = []struct{ suffix, name string }{
	{"cloudfront.net", "AWS CloudFront"}, {"amazonaws.com", "AWS"}, {"elb.amazonaws.com", "AWS ELB"},
	{"azureedge.net", "Azure CDN"}, {"azurewebsites.net", "Azure App Service"}, {"trafficmanager.net", "Azure Traffic Manager"},
	{"cloudapp.azure.com", "Azure"}, {"cloudapp.net", "Azure"}, {"windows.net", "Azure"},
	{"fastly.net", "Fastly"}, {"edgekey.net", "Akamai"}, {"akamaiedge.net", "Akamai"}, {"akamai.net", "Akamai"},
	{"cloudflare.net", "Cloudflare"}, {"vercel-dns.com", "Vercel"}, {"vercel.app", "Vercel"},
	{"netlify.app", "Netlify"}, {"netlify.com", "Netlify"}, {"herokuapp.com", "Heroku"}, {"herokudns.com", "Heroku"},
	{"github.io", "GitHub Pages"}, {"googleusercontent.com", "Google Cloud"}, {"appspot.com", "Google App Engine"},
	{"run.app", "Google Cloud Run"}, {"bc.googleusercontent.com", "Google Cloud"}, {"firebaseapp.com", "Firebase"},
	{"web.app", "Firebase"}, {"wpengine.com", "WP Engine"}, {"myshopify.com", "Shopify"}, {"squarespace.com", "Squarespace"},
	{"wixdns.net", "Wix"}, {"pantheonsite.io", "Pantheon"}, {"incapdns.net", "Imperva"}, {"sucuri.net", "Sucuri"},
	{"digitaloceanspaces.com", "DigitalOcean"}, {"linode.com", "Linode"}, {"ovh.net", "OVH"}, {"hetzner.com", "Hetzner"},
}

func hasDomainSuffix(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// providerFromName returns the provider a CNAME target or PTR name points to, or "".
func providerFromName(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, h := range providerHints {
		if hasDomainSuffix(name, h.suffix) {
			return h.name
		}
	}
	return ""
}

// inCloudflare reports whether ip is in Cloudflare's published ranges.
func inCloudflare(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range cloudflareNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// sharedInfra is true for addresses that belong to someone else's shared platform:
// neighbor sweeps and similar probing skip them.
func sharedInfra(ip netip.Addr, ptr string) bool {
	return inCloudflare(ip) || providerFromName(ptr) != ""
}
