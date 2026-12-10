package recon

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsOverride holds the resolvers the user fixed with --dns / `dns:`; nil means "use the system's".
// Known limit: one process-wide setting (a scan at a time); move it into Plan/Resolver if scans ever run in parallel.
var dnsOverride atomic.Pointer[[]string]

// SetDNSServers makes every DNS query use these resolvers (host:port, already parsed); nil restores the system's.
func SetDNSServers(servers []string) {
	if len(servers) == 0 {
		dnsOverride.Store(nil)
		return
	}
	dnsOverride.Store(&servers)
}

func dnsServersOverride() []string {
	if p := dnsOverride.Load(); p != nil {
		return *p
	}
	return nil
}

// ParseDNSServers validates "1.1.1.1", "1.1.1.1:5353", "2606:4700::1111" or "[::1]:53" and returns host:port.
func ParseDNSServers(in []string) ([]string, error) {
	var out []string
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, net.JoinHostPort(ip.String(), "53"))
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("resolvedor DNS inválido %q: use una IP (1.1.1.1, 2606:4700::1111) o IP:puerto (1.1.1.1:5353, [::1]:53)", raw)
		}
		out = append(out, ap.String())
	}
	return out, nil
}

// stdResolver is Go's resolver, or one that only talks to the user's --dns servers.
func stdResolver() *net.Resolver {
	servers := dnsServersOverride()
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	var n atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, servers[int(n.Add(1)-1)%len(servers)])
	}}
}

// systemServers returns the resolvers of this machine (resolv.conf) or a public fallback.
func systemServers() []string {
	if o := dnsServersOverride(); len(o) > 0 {
		return o
	}
	var out []string
	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if fs := strings.Fields(sc.Text()); len(fs) >= 2 && fs[0] == "nameserver" {
				out = append(out, net.JoinHostPort(fs[1], "53"))
			}
		}
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return out
}

func buildQuery(name string, qt dnsmessage.Type, rd bool) ([]byte, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: rd},
		Questions: []dnsmessage.Question{{Name: n, Type: qt, Class: dnsmessage.ClassINET}}}
	return m.Pack()
}

// rawQuery asks one server directly (UDP, TCP when truncated) and returns the whole message,
// including answers that Go's resolver hides (a CNAME chain that ends in NXDOMAIN).
func rawQuery(ctx context.Context, server, name string, qt dnsmessage.Type) (dnsmessage.Message, error) {
	var m dnsmessage.Message
	q, err := buildQuery(name, qt, true)
	if err != nil {
		return m, err
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return m, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write(q); err != nil {
		return m, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return m, err
	}
	if err = m.Unpack(buf[:n]); err != nil {
		return m, err
	}
	if m.Truncated {
		return tcpQuery(ctx, server, q)
	}
	return m, nil
}

func tcpQuery(ctx context.Context, server string, q []byte) (dnsmessage.Message, error) {
	var m dnsmessage.Message
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return m, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msgs, err := tcpExchange(conn, q, 1)
	if err != nil || len(msgs) == 0 {
		return m, errors.Join(err, errors.New("sin respuesta TCP"))
	}
	return msgs[0], nil
}

// tcpExchange sends q and reads up to max framed messages.
func tcpExchange(conn net.Conn, q []byte, max int) ([]dnsmessage.Message, error) {
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var out []dnsmessage.Message
	for len(out) < max {
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return out, err
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return out, err
		}
		var m dnsmessage.Message
		if err := m.Unpack(b); err != nil {
			return out, err
		}
		out = append(out, m)
	}
	return out, nil
}

// cnameChain returns the CNAME targets answered for name and the response code.
func cnameChain(ctx context.Context, servers []string, name string) (chain []string, rcode dnsmessage.RCode, err error) {
	for _, s := range servers {
		m, e := rawQuery(ctx, s, name, dnsmessage.TypeA)
		if e != nil {
			err = e
			continue
		}
		for _, a := range m.Answers {
			if c, ok := a.Body.(*dnsmessage.CNAMEResource); ok {
				chain = append(chain, strings.ToLower(strings.TrimSuffix(c.CNAME.String(), ".")))
			}
		}
		return chain, m.RCode, nil
	}
	return nil, 0, err
}

const maxAXFRRecords = 50000

// axfr tries a zone transfer from one name server and returns the names in the zone.
// Most servers refuse it; an open one is a finding in itself.
func axfr(ctx context.Context, server, domain string) ([]string, error) {
	q, err := buildQuery(domain, dnsmessage.TypeAXFR, false)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var names []string
	soa, records := 0, 0
	for soa < 2 && records < maxAXFRRecords {
		var l [2]byte
		if _, err = io.ReadFull(conn, l[:]); err != nil {
			break
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err = io.ReadFull(conn, b); err != nil {
			break
		}
		var m dnsmessage.Message
		if err = m.Unpack(b); err != nil {
			break
		}
		if m.RCode != dnsmessage.RCodeSuccess {
			return nil, fmt.Errorf("rechazada (%v)", m.RCode)
		}
		for _, a := range m.Answers {
			records++
			names = append(names, strings.TrimSuffix(a.Header.Name.String(), "."))
			if a.Header.Type == dnsmessage.TypeSOA {
				soa++
			}
		}
	}
	if len(names) == 0 {
		return nil, errors.Join(err, errors.New("sin datos"))
	}
	return names, nil
}

// AXFR asks the domain's own name servers for a zone transfer.
type AXFR struct{}

func (AXFR) Name() string { return "AXFR (servidores NS propios)" }

func (AXFR) Find(ctx context.Context, domain string) ([]Finding, error) {
	nss, err := stdResolver().LookupNS(ctx, domain)
	if err != nil {
		return nil, nil // no NS visible: nothing to try, not a failure
	}
	var out []Finding
	for i, ns := range nss {
		if i >= 8 || ctx.Err() != nil {
			break
		}
		ips, err := stdResolver().LookupNetIP(ctx, "ip", strings.TrimSuffix(ns.Host, "."))
		if err != nil || len(ips) == 0 || !IsPublicIP(ips[0]) {
			continue
		}
		names, err := axfr(ctx, net.JoinHostPort(ips[0].String(), "53"), domain)
		if err != nil {
			continue
		}
		for _, n := range names {
			out = append(out, Finding{Name: n, Reference: "AXFR abierto en " + strings.TrimSuffix(ns.Host, ".")})
		}
	}
	return out, nil
}

// publicBackups are only queried after the system resolver failed for a name.
var publicBackups = []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"}

// backupServers lists the machine's own resolvers first, then public ones, starting at a
// different point per name so the load spreads.
func backupServers(name string) []string {
	all := systemServers()
	if dnsServersOverride() == nil { // with --dns the user's resolvers are the only ones
		all = append(all, publicBackups...)
	}
	seen := map[string]bool{}
	var uniq []string
	for _, s := range all {
		if !seen[s] {
			seen[s] = true
			uniq = append(uniq, s)
		}
	}
	h := 0
	for _, c := range name {
		h = (h*31 + int(c)) % 9973
	}
	start := h % len(uniq)
	return append(append([]string{}, uniq[start:]...), uniq[:start]...)
}

func isNotFound(err error) bool {
	d, ok := err.(*net.DNSError)
	return ok && d.IsNotFound
}

// lookupServers resolves A and AAAA by direct queries, trying each server in order.
func lookupServers(ctx context.Context, servers []string, name string) ([]net.IP, error) {
	var last error = errors.New("sin servidores")
	for _, s := range servers {
		var ips []net.IP
		nx := false
		failed := false
		for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			m, err := rawQuery(ctx, s, name, qt)
			if err != nil {
				failed, last = true, err
				break
			}
			switch m.RCode {
			case dnsmessage.RCodeNameError:
				nx = true
			case dnsmessage.RCodeSuccess:
				for _, a := range m.Answers {
					switch b := a.Body.(type) {
					case *dnsmessage.AResource:
						ips = append(ips, net.IP(b.A[:]))
					case *dnsmessage.AAAAResource:
						ips = append(ips, net.IP(b.AAAA[:]))
					}
				}
			default:
				failed, last = true, fmt.Errorf("%s: %v", s, m.RCode)
			}
		}
		switch {
		case len(ips) > 0:
			return ips, nil
		case nx && !failed:
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
	}
	return nil, last
}

// StdResolver exposes the resolver that honors --dns to callers outside the package (reverse lookups).
func StdResolver() *net.Resolver { return stdResolver() }
