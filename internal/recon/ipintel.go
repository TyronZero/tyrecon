package recon

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IPInfo describes one address the scan found. Shared means a CDN or cloud platform
// that serves other customers too: it is never swept or port scanned.
type IPInfo struct {
	IP        string   `json:"ip"`
	PTR       string   `json:"ptr,omitempty"`
	Provider  string   `json:"provider,omitempty"`
	Shared    bool     `json:"shared"`
	OpenPorts []int    `json:"open_ports,omitempty"`
	Names     []string `json:"names,omitempty"`
	// Declared marks addresses inside a block the operator declared as the target's own.
	Declared bool       `json:"declared,omitempty"`
	Web      []WebCheck `json:"web,omitempty"`
	// CatchAll marks an address that accepts connections on any port (firewall, proxy or tarpit):
	// its open ports prove nothing until a banner confirms them.
	CatchAll bool `json:"catch_all,omitempty"`
	// Verified maps an open port to the short banner that confirmed its service.
	Verified map[int]string `json:"verified,omitempty"`
}

// PortsLabel lists the open ports, marking those confirmed by banner and catch-all addresses.
func (i IPInfo) PortsLabel() string {
	if len(i.OpenPorts) == 0 {
		return "-"
	}
	s := make([]string, len(i.OpenPorts))
	for k, p := range i.OpenPorts {
		s[k] = strconv.Itoa(p)
		if _, ok := i.Verified[p]; ok {
			s[k] += " (confirmado)"
		}
	}
	out := strings.Join(s, ", ")
	if i.CatchAll {
		out += " [acepta todo: sin confirmar no es fiable]"
	}
	return out
}

const (
	maxRangeBits  = 20 // largest block accepted per range: /20 (4096 addresses)
	maxRangeAddrs = 16384
)

// ParseRanges validates declared blocks: public IPv4 only, at most /20 each.
func ParseRanges(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	total := 0
	for _, s := range in {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("rango inválido %q: use CIDR, por ejemplo 203.0.113.0/24", s)
		}
		p = p.Masked()
		if !p.Addr().Is4() || p.Bits() < maxRangeBits || !IsPublicIP(p.Addr()) {
			return nil, fmt.Errorf("rango %s no admitido: solo IPv4 público y de /%d o más pequeño", s, maxRangeBits)
		}
		total += 1 << (32 - p.Bits())
		out = append(out, p)
	}
	if total > maxRangeAddrs {
		return nil, fmt.Errorf("los rangos suman %d direcciones; el máximo por escaneo es %d", total, maxRangeAddrs)
	}
	return out, nil
}

func inRanges(ip netip.Addr, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

const (
	maxIPs      = 400
	maxBlocks   = 12
	connectWait = 1500 * time.Millisecond
	// tarpitMin: this many open scanned ports only raises an informative issue; CatchAll comes from canaries alone.
	tarpitMin = 16
)

// maxPortTasks caps the TCP connects of one scan; a variable so tests can shrink it.
var maxPortTasks = 20000

// dialPort connects to one TCP port of an address; a variable so tests can redirect it.
var dialPort = func(ctx context.Context, ip string, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: connectWait}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// canaryPorts are ports no host should have open: port 1 and two distinct random high ones.
// A catch-all address connects on all of them; a real service can sit on at most one random port.
var canaryPorts = func() []int {
	a, b := 40000+rand.IntN(20000), 40000+rand.IntN(19999)
	if b >= a {
		b++
	}
	return []int{1, a, b}
}

// canaryHits is how many canaries must connect to mark an address CatchAll.
const canaryHits = 2

var scanPorts = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 993, 995, 1433, 1521, 2049, 2375, 3000,
	3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017}

type ptrLookup interface {
	LookupAddr(context.Context, string) ([]string, error)
}

// ipIntel reverse-resolves the addresses found, sweeps the /24 of each address by reverse DNS,
// and optionally TCP-connects common ports, only on addresses that are not CDN or cloud. It returns in-scope names learned from reverse DNS.
func ipIntel(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event)) []string {
	pl, ok := res.(ptrLookup)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var ips []netip.Addr
	names := map[string][]string{}
	for _, a := range r.Assets {
		for _, s := range a.IPs {
			ip, err := netip.ParseAddr(s)
			if err != nil || !IsPublicIP(ip) {
				continue
			}
			names[s] = append(names[s], a.Name)
			if !seen[s] && len(ips) < maxIPs {
				seen[s] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil
	}
	send(Event{Stage: "ip", Kind: "start", Total: len(ips), Msg: fmt.Sprintf("%d direcciones", len(ips))})
	infos := make([]IPInfo, len(ips))
	var mu sync.Mutex
	done := 0
	found := map[string]bool{}
	var fresh []string
	learn := func(ptrs []string) {
		for _, h := range ptrs {
			if n, err := NormalizeAsset(h, r.Domain); err == nil && !found[n] {
				found[n] = true
				fresh = append(fresh, n)
			}
		}
	}
	forEach(ctx, len(ips), l.DNSWorkers, l.DNSQPS, func(ctx context.Context, i int) {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ptrs, _ := pl.LookupAddr(qctx, ips[i].String())
		cancel()
		ptr := ""
		if len(ptrs) > 0 {
			ptr = clean(strings.TrimSuffix(ptrs[0], "."), 120)
		}
		info := IPInfo{IP: ips[i].String(), PTR: ptr, Names: names[ips[i].String()]}
		info.Shared = sharedInfra(ips[i], ptr) && !inRanges(ips[i], p.OwnRanges)
		info.Declared = inRanges(ips[i], p.OwnRanges)
		if inCloudflare(ips[i]) {
			info.Provider = "Cloudflare"
		} else {
			info.Provider = providerFromName(ptr)
		}
		infos[i] = info
		mu.Lock()
		learn(ptrs)
		done++
		d := done
		mu.Unlock()
		send(Event{Stage: "ip", Kind: "progress", Done: d, Total: len(ips)})
	})
	// Reverse-DNS sweep of the neighboring addresses (DNS only, no connection to them).
	for _, block := range ownBlocks(infos) {
		if ctx.Err() != nil {
			break
		}
		sweepBlock(ctx, pl, block, l, func(ptrs []string) { mu.Lock(); learn(ptrs); mu.Unlock() })
	}
	if len(p.OwnRanges) > 0 {
		infos = sweepDeclared(ctx, infos, pl, p.OwnRanges, l, send, func(ptrs []string) { mu.Lock(); learn(ptrs); mu.Unlock() })
	}
	if p.PortScan || len(p.OwnRanges) > 0 {
		scanOwnPorts(ctx, infos, l, send)
	}
	if len(p.OwnRanges) > 0 {
		for _, n := range fingerprintDeclared(ctx, infos, r.Domain, l) {
			mu.Lock()
			learn([]string{n})
			mu.Unlock()
		}
	}
	r.IPInfo = infos
	sort.Slice(r.IPInfo, func(i, j int) bool { return r.IPInfo[i].IP < r.IPInfo[j].IP })
	send(Event{Stage: "ip", Kind: "done", Done: len(ips), Total: len(ips), Msg: fmt.Sprintf("%d nombres por DNS inverso", len(fresh))})
	return fresh
}

// ownBlocks returns the /24 blocks to sweep with reverse DNS. Reverse DNS only asks DNS,
// it never contacts the hosts, so cloud blocks are included; Cloudflare is skipped (no useful PTR).
func ownBlocks(infos []IPInfo) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, in := range infos {
		ip, err := netip.ParseAddr(in.IP)
		if err != nil || in.Provider == "Cloudflare" || !ip.Is4() || len(out) >= maxBlocks {
			continue
		}
		pf, _ := ip.Prefix(24)
		if !seen[pf] {
			seen[pf] = true
			out = append(out, pf)
		}
	}
	return out
}

func sweepBlock(ctx context.Context, pl ptrLookup, block netip.Prefix, l Limits, learn func([]string)) {
	base := block.Addr().As4()
	forEach(ctx, 254, l.DNSWorkers, l.DNSQPS, func(ctx context.Context, i int) {
		a := netip.AddrFrom4([4]byte{base[0], base[1], base[2], byte(i + 1)})
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ptrs, _ := pl.LookupAddr(qctx, a.String())
		cancel()
		if len(ptrs) > 0 {
			learn(ptrs)
		}
	})
}

// scanOwnPorts does a plain TCP connect on common ports of non-shared addresses.
// shortcut: connect scan plus read-only banner probes on risky ports only (probe.go), no general service detection.
func scanOwnPorts(ctx context.Context, infos []IPInfo, l Limits, send func(Event)) {
	type task struct{ ip, port int }
	var tasks []task
	var scanned []int // addresses inside the task budget: only these get canaries
	for i, in := range infos {
		if in.Shared || len(tasks) >= maxPortTasks {
			continue
		}
		scanned = append(scanned, i)
		for pi := range scanPorts {
			if len(tasks) < maxPortTasks {
				tasks = append(tasks, task{i, pi})
			}
		}
	}
	if len(tasks) == 0 {
		return
	}
	send(Event{Stage: "puertos", Kind: "start", Total: len(tasks), Msg: "TCP en IP propias (sin CDN/nube)"})
	// Canary: an address that connects on most ports nobody opens accepts everything (one open port is a real service).
	forEach(ctx, len(scanned), 16, 0, func(ctx context.Context, n int) {
		i := scanned[n]
		hits := 0
		for _, p := range canaryPorts() { // 3 sequential connects per address: bounded by the 16 workers
			if c, err := dialPort(ctx, infos[i].IP, p); err == nil {
				_ = c.Close()
				hits++
			}
		}
		infos[i].CatchAll = hits >= canaryHits // each worker owns its own index
	})
	var mu sync.Mutex
	done := 0
	forEach(ctx, len(tasks), 64, 200, func(ctx context.Context, n int) {
		t := tasks[n]
		c, err := dialPort(ctx, infos[t.ip].IP, scanPorts[t.port])
		mu.Lock()
		if err == nil {
			_ = c.Close()
			infos[t.ip].OpenPorts = append(infos[t.ip].OpenPorts, scanPorts[t.port])
		}
		done++
		dn := done
		mu.Unlock()
		if dn%50 == 0 || dn == len(tasks) {
			send(Event{Stage: "puertos", Kind: "progress", Done: dn, Total: len(tasks)})
		}
	})
	type vtask struct {
		ip int
		p  probe
	}
	var vt []vtask
	for i := range infos {
		sort.Ints(infos[i].OpenPorts)
		for _, port := range infos[i].OpenPorts {
			if p, ok := probeFor(port); ok {
				vt = append(vt, vtask{i, p})
			}
		}
	}
	forEach(ctx, len(vt), 32, 100, func(ctx context.Context, n int) {
		t := vt[n]
		c, err := dialPort(ctx, infos[t.ip].IP, t.p.port)
		if err != nil {
			return
		}
		ev := probeConn(ctx, c, t.p)
		if tp, ok := tlsProbeFor(t.p.port); ev == "" && ok {
			if c, err := dialPort(ctx, infos[t.ip].IP, tp.port); err == nil {
				ev = probeConn(ctx, c, tp)
			}
		}
		if ev != "" {
			mu.Lock()
			if infos[t.ip].Verified == nil {
				infos[t.ip].Verified = map[int]string{}
			}
			infos[t.ip].Verified[t.p.port] = ev
			mu.Unlock()
		}
	})
	send(Event{Stage: "puertos", Kind: "done", Done: len(tasks), Total: len(tasks)})
}

// resolveDangling fills the CNAME chain of unresolved names with direct DNS queries,
// because the system resolver hides a chain that ends in NXDOMAIN.
func resolveDangling(ctx context.Context, r *Result, res Resolver, l Limits) {
	sv, ok := res.(interface{ servers() []string })
	if !ok {
		return
	}
	servers := sv.servers()
	var idx []int
	for i, a := range r.Assets {
		if a.Status == "sin_resolucion" && len(a.CNAMEs) == 0 && len(idx) < 500 {
			idx = append(idx, i)
		}
	}
	forEach(ctx, len(idx), l.DNSWorkers, l.DNSQPS, func(ctx context.Context, n int) {
		a := &r.Assets[idx[n]]
		if chain, _, err := cnameChain(ctx, servers, a.Name); err == nil && len(chain) > 0 {
			a.CNAMEs = chain
		}
	})
}

var discoveryPorts = []int{22, 80, 443, 445, 3389, 8080, 8443}

// sweepDeclared enumerates the declared blocks: reverse DNS of every address, then a
// connect probe on a few ports to find live hosts, which join infos for the full port scan.
func sweepDeclared(ctx context.Context, infos []IPInfo, pl ptrLookup, ranges []netip.Prefix, l Limits, send func(Event), learn func([]string)) []IPInfo {
	var addrs []netip.Addr
	for _, r := range ranges {
		for a := r.Addr(); r.Contains(a); a = a.Next() {
			addrs = append(addrs, a)
		}
	}
	send(Event{Stage: "rangos", Kind: "start", Total: len(addrs), Msg: fmt.Sprintf("%d direcciones declaradas", len(addrs))})
	ptr := make([]string, len(addrs))
	alive := make([]bool, len(addrs))
	var mu sync.Mutex
	done := 0
	forEach(ctx, len(addrs), l.DNSWorkers, l.DNSQPS, func(ctx context.Context, i int) {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ptrs, _ := pl.LookupAddr(qctx, addrs[i].String())
		cancel()
		if len(ptrs) > 0 {
			ptr[i] = clean(strings.TrimSuffix(ptrs[0], "."), 120)
			learn(ptrs)
		}
	})
	forEach(ctx, len(addrs)*len(discoveryPorts), 64, 200, func(ctx context.Context, n int) {
		i, pi := n/len(discoveryPorts), n%len(discoveryPorts)
		if alive[i] {
			mu.Lock()
			done++
			mu.Unlock()
			return
		}
		d := net.Dialer{Timeout: connectWait}
		if c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addrs[i].String(), fmt.Sprint(discoveryPorts[pi]))); err == nil {
			_ = c.Close()
			mu.Lock()
			alive[i] = true
			mu.Unlock()
		}
		mu.Lock()
		done++
		dn := done
		mu.Unlock()
		if dn%200 == 0 {
			send(Event{Stage: "rangos", Kind: "progress", Done: dn, Total: len(addrs) * len(discoveryPorts)})
		}
	})
	have := map[string]int{}
	for i, in := range infos {
		have[in.IP] = i
	}
	live := 0
	for i, a := range addrs {
		if !alive[i] {
			continue
		}
		live++
		if j, ok := have[a.String()]; ok {
			infos[j].Declared, infos[j].Shared = true, false
			continue
		}
		infos = append(infos, IPInfo{IP: a.String(), PTR: ptr[i], Declared: true})
	}
	send(Event{Stage: "rangos", Kind: "done", Done: live, Total: len(addrs), Msg: fmt.Sprintf("%d equipos vivos", live)})
	return infos
}

var webPortSchemes = map[int]string{80: "http", 443: "https", 8080: "http", 8443: "https", 8000: "http", 8888: "http", 3000: "http"}

// fingerprintDeclared fetches the web root by IP on open web ports of declared hosts and
// returns in-scope names seen in their certificates and pages.
func fingerprintDeclared(ctx context.Context, infos []IPInfo, scope string, l Limits) []string {
	type task struct{ i, port int }
	var tasks []task
	for i, in := range infos {
		if !in.Declared {
			continue
		}
		for _, p := range in.OpenPorts {
			if _, ok := webPortSchemes[p]; ok {
				tasks = append(tasks, task{i, p})
			}
		}
	}
	client := publicOnlyClient()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var mu sync.Mutex
	var names []string
	forEach(ctx, len(tasks), l.WebWorkers, l.WebQPS, func(ctx context.Context, n int) {
		t := tasks[n]
		c := fetchWeb(ctx, client, webEndpoint{webPortSchemes[t.port], t.port}, infos[t.i].IP, scope)
		mu.Lock()
		defer mu.Unlock()
		infos[t.i].Web = append(infos[t.i].Web, c)
		for _, s := range append(append([]string{}, c.CertSANs...), c.Hosts...) {
			if nm, err := NormalizeAsset(s, scope); err == nil && nm == s {
				names = append(names, s)
			}
		}
	})
	return names
}
