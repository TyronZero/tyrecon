package recon

import (
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// fake serves handler on 127.0.0.1 for every connection until the test ends.
func fake(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return l.Addr().String()
}

func say(s string) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 1024) // bigger than any probe request: unread data at close would send RST
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		c.Read(buf)
		c.Write([]byte(s))
	}
}

const dockerOK = "HTTP/1.0 200 OK\r\nApi-Version: 1.43\r\nServer: Docker/24.0.5 (linux)\r\nContent-Type: application/json\r\n\r\n{\"Version\":\"24.0.5\"}"

var positives = map[int]string{
	21:    "220 (vsFTPd 3.0.5)\r\n",
	23:    "\xff\xfd\x18\xff\xfd\x20",
	3306:  "\x4a\x00\x00\x00\x0a8.0.36\x00\x01\x00\x00\x00abcdefgh\x00",
	5900:  "RFB 003.008\n",
	6379:  "+PONG\r\n",
	11211: "VERSION 1.6.21\r\n",
	2375:  dockerOK,
	9200:  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"name\":\"n1\",\"cluster_name\":\"docker-cluster\"}",
	5432:  "S",
	22:    "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
	25:    "220 mail.example.com ESMTP Postfix\r\n",
	587:   "220 mail.example.com ESMTP Postfix\r\n",
	110:   "+OK Dovecot ready.\r\n",
	143:   "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n",
	3389:  "\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00",
}

func TestProbesConfirmRealAnswersOnly(t *testing.T) {
	if len(positives) != len(probes) {
		t.Fatalf("faltan casos: %d positivos, %d sondas", len(positives), len(probes))
	}
	for _, p := range probes {
		p := p
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			if got := probeAddr(context.Background(), fake(t, say(positives[p.port])), p); got == "" {
				t.Fatalf("positivo no confirmado")
			}
			negatives := map[string]func(net.Conn){
				"mudo":      func(c net.Conn) { io.Copy(io.Discard, c) },
				"eco":       func(c net.Conn) { io.Copy(c, c) },
				"http400":   say("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
				"aleatorio": say("\x8f\x02\xa7\x11zz\x00\x13\xfe"),
				"cierre":    func(c net.Conn) {},
				"lento": func(c net.Conn) {
					for _, b := range []byte(positives[p.port]) {
						c.Write([]byte{b})
						time.Sleep(400 * time.Millisecond)
					}
				},
			}
			for name, h := range negatives {
				if name == "lento" && len(positives[p.port]) <= 1 {
					continue // one byte cannot be slow
				}
				if got := probeAddr(context.Background(), fake(t, h), p); got != "" {
					t.Errorf("%s confirmó con %q", name, got)
				}
			}
		})
	}
}

func FuzzValidators(f *testing.F) {
	for _, s := range positives {
		f.Add(s)
	}
	f.Add("HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\nx")
	f.Add("HTTP/1.1 401\r\n\r\n{\"error\":{\"type\":\"security_exception\"}}")
	f.Add("HTTP/1.1 401\r\nWww-Authenticate: realm=\"security\"\r\n\r\n")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			s = s[:4096]
		}
		for _, p := range append(append([]probe{}, probes...), tlsProbes...) {
			ev := p.ok([]byte(s))
			if len(ev) > 200 {
				t.Fatalf("%s: evidencia sin límite (%d)", p.name, len(ev))
			}
			// Fixed texts may carry accents ("negociación"), but no byte of the answer may leak as control or invalid UTF-8.
			for _, r := range ev {
				if !unicode.IsPrint(r) || r == utf8.RuneError {
					t.Fatalf("%s: evidencia no imprimible: %q", p.name, ev)
				}
			}
		}
	})
}

// redirectAll sends every dialPort to one local address.
func redirectAll(t *testing.T, addr string) {
	old := dialPort
	dialPort = func(ctx context.Context, _ string, _ int) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
	}
	t.Cleanup(func() { dialPort = old })
}

func TestCatchAllByCanaryKeepsPortsAndOneMediumIssue(t *testing.T) {
	redirectAll(t, fake(t, func(c net.Conn) { io.Copy(io.Discard, c) }))
	infos := []IPInfo{{IP: "203.0.113.9"}}
	scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
	if !infos[0].CatchAll || len(infos[0].OpenPorts) != len(scanPorts) || len(infos[0].Verified) != 0 {
		t.Fatalf("%+v", infos[0])
	}
	r := Result{IPInfo: infos}
	analyze(&r, time.Now())
	medium := 0
	for _, is := range r.Issues {
		if is.Severity == "alta" {
			t.Fatalf("alta sin confirmar: %+v", is)
		}
		if is.Severity == "media" && strings.Contains(is.Title, "acepta conexiones") {
			medium++
			if !strings.Contains(is.Detail, "0 confirmados") {
				t.Fatalf("detalle: %s", is.Detail)
			}
		}
	}
	if medium != 1 {
		t.Fatalf("issues=%+v", r.Issues)
	}
}

func TestManyOpenPortsWithoutCanariesIsNotCatchAll(t *testing.T) {
	// The canary fails (nothing listens on its ports), but 20 scanned ports answer.
	srv := fake(t, say("+PONG\r\n"))
	open := map[int]bool{}
	for _, p := range scanPorts[:19] {
		open[p] = true
	}
	open[6379] = true
	old, oc := dialPort, canaryPorts
	canaryPorts = func() []int { return []int{1, 59999} }
	dialPort = func(ctx context.Context, _ string, port int) (net.Conn, error) {
		if !open[port] {
			return nil, io.EOF
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srv)
	}
	t.Cleanup(func() { dialPort, canaryPorts = old, oc })
	infos := []IPInfo{{IP: "203.0.113.9"}}
	scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
	if infos[0].CatchAll || len(infos[0].OpenPorts) != 20 {
		t.Fatalf("%+v", infos[0])
	}
	if ev := infos[0].Verified[6379]; ev == "" || infos[0].Verified[21] != "" {
		t.Fatalf("verified=%v", infos[0].Verified)
	}
	r := Result{IPInfo: infos}
	analyze(&r, time.Now())
	high, info := map[string]bool{}, 0
	for _, is := range r.Issues {
		if is.Severity == "alta" {
			high[is.Title] = true
		}
		if is.Severity == "baja" && strings.Contains(is.Title, "sin confirmar") {
			t.Fatalf("degradado: %+v", is)
		}
		if is.Severity == "media" && strings.Contains(is.Title, "20 puertos abiertos de 33") {
			info++
		}
	}
	if !high["Redis expuesto (203.0.113.9:6379)"] || !high["SMB expuesto (203.0.113.9:445)"] || info != 1 {
		t.Fatalf("issues=%+v", r.Issues)
	}
}

func TestNormalIPUnconfirmedStaysHigh(t *testing.T) {
	r := Result{IPInfo: []IPInfo{{IP: "203.0.113.5", OpenPorts: []int{22, 6379}}}}
	analyze(&r, time.Now())
	if len(r.Issues) != 1 || r.Issues[0].Severity != "alta" {
		t.Fatalf("%+v", r.Issues)
	}
}

func TestProbeDeadlineIsAbsoluteAgainstTarpit(t *testing.T) {
	drip := fake(t, func(c net.Conn) {
		for i := 0; i < 100; i++ {
			if _, err := c.Write([]byte{'2'}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	p, _ := probeFor(21)
	p.max = 256
	start := time.Now()
	got := probeAddr(context.Background(), drip, p)
	if el := time.Since(start); el > probeWait+500*time.Millisecond || got != "" {
		t.Fatalf("tardó %v, evidencia %q", el, got)
	}
}

func TestProbeStopsOnContextCancel(t *testing.T) {
	drip := fake(t, func(c net.Conn) {
		for i := 0; i < 100; i++ {
			if _, err := c.Write([]byte{'2'}); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	p, _ := probeFor(21)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	probeAddr(ctx, drip, p)
	if el := time.Since(start); el > 800*time.Millisecond {
		t.Fatalf("no respetó el contexto: %v", el)
	}
}

func TestFTPBannerNeedsFTPEvidence(t *testing.T) {
	p, _ := probeFor(21)
	for b, want := range map[string]bool{
		"220 mail.example.com ESMTP Postfix\r\n": false,
		"220 smtp.example.com ready\r\n":         false,
		"220 ProFTPD FTP SMTP\r\n":               false,
		"220 ready\r\n":                          false,
		"220 (vsFTPd 3.0.5)\r\n":                 true,
		"220 ProFTPD Server (x)\r\n":             true,
		"220-FileZilla Server 1.8\r\n":           true,
		"220 Microsoft FTP Service\r\n":          true,
	} {
		if got := p.ok([]byte(b)) != ""; got != want {
			t.Errorf("%q: confirmado=%v", b, got)
		}
	}
}

func TestCanariesOnlyForAddressesInsideTaskBudget(t *testing.T) {
	oldMax := maxPortTasks
	maxPortTasks = 5 * len(scanPorts)
	t.Cleanup(func() { maxPortTasks = oldMax })
	n := 8
	infos := make([]IPInfo, n)
	for i := range infos {
		infos[i].IP = fmt.Sprintf("10.%d.%d.1", i/250, i%250)
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	old, oc := dialPort, canaryPorts
	canaryPorts = func() []int { return []int{1} }
	dialPort = func(_ context.Context, ip string, _ int) (net.Conn, error) {
		mu.Lock()
		seen[ip] = true
		mu.Unlock()
		return nil, io.EOF
	}
	t.Cleanup(func() { dialPort, canaryPorts = old, oc })
	scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
	budget := (maxPortTasks + len(scanPorts) - 1) / len(scanPorts)
	for i, in := range infos {
		if (i >= budget) == seen[in.IP] {
			t.Fatalf("ip %d (%s) sondeada=%v, presupuesto %d", i, in.IP, seen[in.IP], budget)
		}
	}
}

// canaryScan runs the canary stage for one address where only the given canary ports connect.
func canaryScan(t *testing.T, canaries, open []int) IPInfo {
	srv := fake(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	old, oc := dialPort, canaryPorts
	canaryPorts = func() []int { return canaries }
	dialPort = func(ctx context.Context, _ string, port int) (net.Conn, error) {
		if !slices.Contains(open, port) {
			return nil, io.EOF
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", srv)
	}
	t.Cleanup(func() { dialPort, canaryPorts = old, oc })
	infos := []IPInfo{{IP: "203.0.113.9"}}
	scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
	return infos[0]
}

func TestCatchAllNeedsTwoOfThreeCanaries(t *testing.T) {
	c := []int{1, 41000, 42000}
	for name, tc := range map[string]struct {
		open []int
		want bool
	}{
		"ninguno":       {nil, false},
		"solo alto":     {[]int{41000}, false}, // a real service on the random port
		"solo puerto 1": {[]int{1}, false},
		"dos de tres":   {[]int{1, 42000}, true},
		"dos altos":     {[]int{41000, 42000}, true},
		"tres de tres":  {c, true},
	} {
		if got := canaryScan(t, c, tc.open).CatchAll; got != tc.want {
			t.Errorf("%s: CatchAll=%v", name, got)
		}
	}
}

func TestDefaultCanariesDistinctAndRandom(t *testing.T) {
	seen := map[int]bool{}
	for range 200 {
		c := canaryPorts()
		if len(c) != 3 || c[0] != 1 || c[1] == c[2] {
			t.Fatalf("canarios %v", c)
		}
		for _, p := range c[1:] {
			if p < 40000 || p >= 60000 {
				t.Fatalf("fuera de rango: %v", c)
			}
			seen[p] = true
		}
	}
	if len(seen) < 50 {
		t.Fatalf("puertos poco aleatorios: %d distintos", len(seen))
	}
}

func TestCanaryDialsBoundedToThreePerAddress(t *testing.T) {
	var mu sync.Mutex
	dials := 0
	old := dialPort
	dialPort = func(context.Context, string, int) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return nil, io.EOF
	}
	t.Cleanup(func() { dialPort = old })
	infos := []IPInfo{{IP: "203.0.113.1"}, {IP: "203.0.113.2"}}
	scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
	if want := 2 * (3 + len(scanPorts)); dials != want {
		t.Fatalf("conexiones=%d, esperadas %d", dials, want)
	}
}

// The mail and SSH greetings must not be taken for one another (a 220 FTP banner is not SMTP).
func TestPassiveBannerValidatorsAreStrict(t *testing.T) {
	for name, tc := range map[string]struct {
		port int
		in   string
		want bool
	}{
		"ssh 2.0":            {22, "SSH-2.0-OpenSSH_9.6\r\n", true},
		"ssh 1.99":           {22, "SSH-1.99-Cisco-1.25\n", true},
		"ssh 1.5 no":         {22, "SSH-1.5-old\r\n", false},
		"ssh sin guion":      {22, "SSH-2.0\r\n", false},
		"ssh minúsculas":     {22, "ssh-2.0-x\r\n", false},
		"ssh binario":        {22, "SSH-2.0-\x00\x01\r\n", false},
		"smtp sin esmtp":     {25, "220 hola\r\n", false},
		"smtp con guion":     {25, "220-mail ESMTP\r\n", false},
		"ftp 220":            {25, "220 (vsFTPd 3.0.5)\r\n", false},
		"smtp 587":           {587, "220 smtp.example.com SMTP ready\r\n", true},
		"pop3 ok":            {110, "+OK\r\n", true},
		"pop3 pegado":        {110, "+OKAY\r\n", false},
		"pop3 err":           {110, "-ERR no\r\n", false},
		"imap bye":           {143, "* BYE go away\r\n", false},
		"imap pegado":        {143, "* OKAY\r\n", false},
		"http en pop3":       {110, "HTTP/1.1 400 Bad Request\r\n\r\n", false},
		"imap binario en ok": {143, "* OK \x01\x02\r\n", false},
	} {
		p, _ := probeFor(tc.port)
		if got := p.ok([]byte(tc.in)) != ""; got != tc.want {
			t.Errorf("%s: confirmado=%v, quería %v", name, got, tc.want)
		}
	}
}

// These ports are not risky: a confirmed banner marks the port list but raises no issue.
func TestPassiveBannerPortsRaiseNoIssues(t *testing.T) {
	r := Result{Domain: "example.com", IPInfo: []IPInfo{{IP: "203.0.113.5", OpenPorts: []int{22, 25, 110, 143, 587},
		Verified: map[int]string{22: "SSH-2.0-x", 25: "220 x ESMTP", 110: "+OK", 143: "* OK", 587: "220 x ESMTP"}}}}
	analyze(&r, time.Now())
	if len(r.Issues) != 0 {
		t.Fatalf("%+v", r.Issues)
	}
	if got := r.IPInfo[0].PortsLabel(); !strings.Contains(got, "22 (confirmado)") || !strings.Contains(got, "143 (confirmado)") {
		t.Fatal(got)
	}
}
