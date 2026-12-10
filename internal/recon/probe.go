package recon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const probeWait = 1500 * time.Millisecond

// probe is a read-only service check on one port: it sends fixed bytes (if any),
// reads at most max bytes and asks ok to validate the answer. ok returns a short
// evidence string, or "" when the answer is not exactly what the service sends.
// Never authenticates and never writes data.
type probe struct {
	port int
	name string
	send []byte
	max  int
	ok   func([]byte) string
	tls  bool // speak TLS first (see tlsProbes)
}

const httpGet = "GET %s HTTP/1.0\r\nHost: localhost\r\nUser-Agent: tyrecon\r\nConnection: close\r\n\r\n"

// SSH, SMTP (25 and 587 in clear), POP3 and IMAP are passive reads: nothing is sent. Implicit-TLS ports (465, 993, 995) have no probe.
// Known limit: SMB, RPC, NetBIOS, Oracle, MSSQL and MongoDB have no probe and stay "sin confirmar"; see ROADMAP.md.
var probes = []probe{
	{21, "FTP", nil, 256, func(b []byte) string {
		// SMTP (and transparent proxies) also greet with 220: demand FTP wording and refuse SMTP.
		if len(b) > 4 && string(b[:3]) == "220" && (b[3] == ' ' || b[3] == '-') {
			l := strings.ToLower(firstLine(b))
			if strings.Contains(l, "smtp") {
				return ""
			}
			for _, k := range []string{"ftp", "filezilla", "microsoft ftp"} {
				if strings.Contains(l, k) {
					return firstLine(b)
				}
			}
		}
		return ""
	}, false},
	{22, "SSH", nil, 255, sshBanner, false},
	{25, "SMTP", nil, 256, smtpBanner, false},
	{587, "SMTP", nil, 256, smtpBanner, false},
	{110, "POP3", nil, 256, func(b []byte) string { return okGreeting(b, "+OK") }, false},
	{143, "IMAP", nil, 256, func(b []byte) string { return okGreeting(b, "* OK") }, false},
	{23, "Telnet", nil, 64, func(b []byte) string {
		if len(b) >= 3 && b[0] == 0xff && b[1] >= 251 && b[1] <= 254 {
			return "negociación Telnet (IAC)"
		}
		return ""
	}, false},
	{3306, "MySQL", nil, 256, func(b []byte) string {
		// 3-byte length, sequence 0, protocol 10, NUL-terminated version starting with a digit.
		if len(b) < 7 || b[3] != 0 || b[4] != 0x0a || b[5] < '0' || b[5] > '9' {
			return ""
		}
		end := bytes.IndexByte(b[5:], 0)
		if end < 1 || end > 64 || !printable(b[5:5+end]) { // real versions (even MariaDB builds) are far shorter
			return ""
		}
		return "MySQL " + string(b[5:5+end])
	}, false},
	{5900, "VNC", nil, 32, func(b []byte) string {
		if len(b) != 12 || string(b[:6]) != "RFB 00" || b[7] != '.' || string(b[8:10]) != "00" || b[11] != '\n' || !isDigit(b[6]) || !isDigit(b[10]) {
			return ""
		}
		return string(b[:11])
	}, false},
	{6379, "Redis", []byte("PING\r\n"), 128, func(b []byte) string {
		for _, p := range []string{"+PONG\r\n", "-NOAUTH ", "-DENIED "} {
			if bytes.HasPrefix(b, []byte(p)) {
				return firstLine(b)
			}
		}
		return ""
	}, false},
	{11211, "Memcached", []byte("version\r\n"), 128, func(b []byte) string {
		if len(b) > 8 && string(b[:8]) == "VERSION " && isDigit(b[8]) {
			return firstLine(b)
		}
		return ""
	}, false},
	{2375, "Docker API", []byte(strings.Replace(httpGet, "%s", "/version", 1)), 512, func(b []byte) string {
		r, body := parseHTTP(b)
		if r == nil || r.StatusCode != 200 {
			return ""
		}
		if (r.Header.Get("Api-Version") != "" && strings.HasPrefix(r.Header.Get("Server"), "Docker/")) || bytes.Contains(body, []byte(`"ApiVersion"`)) {
			if srv := r.Header.Get("Server"); printable([]byte(srv)) { // never echo binary junk from the answer
				return "Docker " + clean(srv, 60)
			}
		}
		return ""
	}, false},
	{9200, "Elasticsearch", []byte(strings.Replace(httpGet, "%s", "/", 1)), 512, func(b []byte) string {
		r, body := parseHTTP(b)
		if r == nil || r.StatusCode != 200 && r.StatusCode != 401 {
			return ""
		}
		if r.Header.Get("X-Elastic-Product") != "" || bytes.Contains(body, []byte(`"cluster_name"`)) ||
			r.StatusCode == 200 && bytes.Contains(body, []byte("You Know, for Search")) ||
			r.StatusCode == 401 && esSecurity(r, body) {
			return "Elasticsearch HTTP " + strconv.Itoa(r.StatusCode)
		}
		return ""
	}, false},
	{5432, "PostgreSQL", []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}, 4, func(b []byte) string {
		if len(b) == 1 && (b[0] == 'S' || b[0] == 'N') {
			return "PostgreSQL SSLRequest=" + string(b)
		}
		return ""
	}, false},
	{3389, "RDP", []byte{3, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}, 128, func(b []byte) string {
		// TPKT header whose length is the whole answer, then an X.224 Connection Confirm (0xD0).
		if len(b) >= 11 && b[0] == 3 && b[1] == 0 && int(b[2])<<8|int(b[3]) == len(b) && b[5] == 0xd0 {
			return "RDP X.224 Connection Confirm"
		}
		return ""
	}, false},
}

// sshBanner: the identification string starts exactly with "SSH-2.<digit>-" or "SSH-1.99-".
func sshBanner(b []byte) string {
	if !(len(b) > 8 && string(b[:6]) == "SSH-2." && isDigit(b[6]) && b[7] == '-' || len(b) > 9 && string(b[:9]) == "SSH-1.99-") {
		return ""
	}
	return firstLine(b)
}

// smtpBanner: a 220 greeting that names SMTP or ESMTP (FTP also greets with 220; its probe refuses "smtp").
func smtpBanner(b []byte) string {
	if len(b) > 4 && string(b[:4]) == "220 " && strings.Contains(strings.ToLower(firstLine(b)), "smtp") {
		return firstLine(b)
	}
	return ""
}

// okGreeting accepts POP3 "+OK" and IMAP "* OK" greetings: the prefix, then a space or the end of the line.
func okGreeting(b []byte, prefix string) string {
	if len(b) < len(prefix) || string(b[:len(prefix)]) != prefix {
		return ""
	}
	if len(b) > len(prefix) && b[len(prefix)] != ' ' && b[len(prefix)] != '\r' && b[len(prefix)] != '\n' {
		return ""
	}
	return firstLine(b)
}

// tlsProbes run only when the plain probe of the same port did not confirm.
// ES 8.x with default security is HTTPS-only: plain HTTP gets the socket closed with 0 bytes.
var tlsProbes = []probe{
	{9200, "Elasticsearch TLS", []byte(strings.Replace(httpGet, "%s", "/", 1)), 512, func(b []byte) string {
		r, body := parseHTTP(b)
		if r == nil {
			return ""
		}
		if r.StatusCode == 401 && esSecurity(r, body) ||
			r.StatusCode == 200 && (r.Header.Get("X-Elastic-Product") != "" || bytes.Contains(body, []byte(`"cluster_name"`))) {
			return "Elasticsearch HTTPS " + strconv.Itoa(r.StatusCode)
		}
		return ""
	}, true},
}

// esSecurity: an ES 401 carries its own marker; realm="security" alone also appears in other products.
// The real 8.13.4 401 has no X-Elastic-Product header but its JSON body has security_exception.
func esSecurity(r *http.Response, body []byte) bool {
	return r.Header.Get("X-Elastic-Product") != "" || bytes.Contains(body, []byte(`"security_exception"`))
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// firstLine returns the first line of b as safe, bounded text; "" when it is not printable ASCII,
// so a validator never confirms (or echoes) a banner with binary junk.
func firstLine(b []byte) string {
	if i := bytes.IndexAny(b, "\r\n"); i >= 0 {
		b = b[:i]
	}
	if !printable(b) {
		return ""
	}
	return clean(string(b), 80)
}

// parseHTTP reads a possibly truncated HTTP/1.x answer; nil when it is not HTTP.
func parseHTTP(b []byte) (*http.Response, []byte) {
	if !bytes.HasPrefix(b, []byte("HTTP/1.")) {
		return nil, nil
	}
	r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return nil, nil
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 512)) // a cut body is expected: the read is capped
	return r, body
}

// probeAddr dials addr and runs p; "" when not confirmed.
func probeAddr(ctx context.Context, addr string, p probe) string {
	d := net.Dialer{Timeout: probeWait}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	return probeConn(ctx, c, p)
}

// probeConn runs p on an open connection, closes it and returns the evidence, or "" when not confirmed.
// The whole probe is capped by one absolute deadline and by ctx, so a tarpit dripping bytes cannot stretch it.
func probeConn(ctx context.Context, c net.Conn, p probe) string {
	ev, _ := probeConnErr(ctx, c, p)
	return ev
}

// probeConnErr is probeConn plus the error of a connection that was lost while talking (unreachable/down;
// a read timeout or a reset is just a silent or closing service and is not reported).
func probeConnErr(ctx context.Context, c net.Conn, p probe) (string, error) {
	buf, err := probeBytesErr(ctx, c, p)
	if len(buf) > 0 {
		return p.ok(buf), nil
	}
	return "", err
}

func probeBytes(ctx context.Context, c net.Conn, p probe) []byte {
	b, _ := probeBytesErr(ctx, c, p)
	return b
}

// probeBytesErr sends p.send and returns what the service answers (nil on any failure) and, when the failure
// was the network becoming unreachable, that error.
func probeBytesErr(ctx context.Context, c net.Conn, p probe) (out []byte, lost error) {
	note := func(err error) {
		if lost == nil && isNetUnreachable(err) {
			lost = err
		}
	}
	raw := c // c is reassigned to the TLS conn below; the closers must keep the raw one (no data race, no close_notify write)
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	deadline := time.Now().Add(probeWait)
	_ = c.SetDeadline(deadline)
	if p.tls {
		// Known limit: no certificate verification, because this is reconnaissance of the service type
		// (targets usually have self-signed certs) and only a fixed GET / with no credentials is sent.
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			note(err)
			return nil, lost
		}
		c = tc
	}
	if len(p.send) > 0 {
		if _, err := c.Write(p.send); err != nil {
			note(err)
			return nil, lost
		}
	}
	buf := make([]byte, 0, p.max)
	chunk := make([]byte, p.max)
	for len(buf) < p.max {
		n, err := c.Read(chunk[:p.max-len(buf)])
		buf = append(buf, chunk[:n]...)
		if err != nil {
			note(err)
			break
		}
		// After the first bytes, wait only briefly for the rest: many services keep the socket open.
		_ = c.SetReadDeadline(minTime(time.Now().Add(150*time.Millisecond), deadline))
	}
	return buf, lost
}

func probeFor(port int) (probe, bool) {
	for _, p := range probes {
		if p.port == port {
			return p, true
		}
	}
	return probe{}, false
}

func tlsProbeFor(port int) (probe, bool) {
	for _, p := range tlsProbes {
		if p.port == port {
			return p, true
		}
	}
	return probe{}, false
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
