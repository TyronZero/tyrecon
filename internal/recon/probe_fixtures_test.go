package recon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Bytes captured once from real services (see fixtures/probes/README.md): no Docker, no network.
var probeFixtures = map[int]string{
	21: "ftp", 23: "telnet", 5900: "vnc", 3389: "rdp", 6379: "redis",
	11211: "memcached", 2375: "docker", 5432: "postgres", 3306: "mysql", 9200: "elasticsearch",
}

func TestProbesConfirmRealCapturedAnswers(t *testing.T) {
	for port, name := range probeFixtures {
		raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "probes", name+".bin"))
		if err != nil {
			t.Fatal(err)
		}
		p, ok := probeFor(port)
		if !ok {
			t.Fatalf("sin sonda para %d", port)
		}
		t.Run(name, func(t *testing.T) {
			if got := probeAddr(context.Background(), fake(t, say(string(raw))), p); got == "" {
				t.Fatalf("la respuesta real de %s no se confirma", name)
			}
		})
	}
}

// fakeTLS is fake() behind a self-signed certificate generated for the test.
func fakeTLS(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	return fakeTLSMax(t, 0, handler)
}

// fakeTLSMax is fakeTLS capped at a TLS version (0: no cap).
func fakeTLSMax(t *testing.T, maxVersion uint16, handler func(net.Conn)) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tyrecon-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MaxVersion: maxVersion, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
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

// elasticsearch-tls.bin: real ES 8.13.4 with default security, captured over TLS by the real probe.
func TestElasticsearchTLSProbeConfirmsRealCapture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "probes", "elasticsearch-tls.bin"))
	if err != nil {
		t.Fatal(err)
	}
	p, ok := tlsProbeFor(9200)
	if !ok {
		t.Fatal("sin sonda TLS para 9200")
	}
	if got := probeAddr(context.Background(), fakeTLS(t, say(string(raw))), p); got == "" {
		t.Fatal("la respuesta real TLS de Elasticsearch no se confirma")
	}
	if plain, _ := probeFor(9200); probeAddr(context.Background(), fakeTLS(t, say(string(raw))), plain) != "" {
		t.Fatal("la sonda en claro no debe hablar TLS")
	}
}

// gateConn holds back the first application-data record (TLS 1.2: type 0x17, sent right after the
// handshake) until ctx is canceled and the connection closed, so the cancellation lands exactly
// between the handshake and the request instead of at a lucky moment.
type gateConn struct {
	net.Conn
	ctx    context.Context
	closed chan struct{}
	once   sync.Once
}

func (g *gateConn) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == 0x17 {
		<-g.ctx.Done()
		<-g.closed
	}
	return g.Conn.Write(b)
}

func (g *gateConn) Close() error {
	g.once.Do(func() { close(g.closed) })
	return g.Conn.Close()
}

// Canceling the context right after the TLS handshake must not race with the TLS upgrade of the
// connection (run with -race): the closer has to touch only the raw conn, never the tls.Conn that
// the request is being written on. The server cancels the moment its handshake is complete; the
// client's request write is gated until that cancellation and the raw close have happened.
func TestProbeTLSCancelAfterHandshakeNoRace(t *testing.T) {
	p, _ := tlsProbeFor(9200)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := fakeTLSMax(t, tls.VersionTLS12, func(c net.Conn) {
		if c.(*tls.Conn).Handshake() == nil {
			cancel() // handshake done on the server: cancel before the client sends its request
		}
		io.Copy(io.Discard, c)
	})
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateConn{Conn: raw, ctx: ctx, closed: make(chan struct{})}
	done := make(chan []byte, 1)
	go func() { done <- probeBytes(ctx, g, p) }()
	select {
	case got := <-done:
		if got != nil {
			t.Fatalf("probe cancelada devolvió %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("la sonda no terminó tras cancelar")
	}
	select {
	case <-g.closed:
	default:
		t.Fatal("la conexión no se cerró")
	}
}

func TestElasticsearchTLSProbeNegatives(t *testing.T) {
	p, _ := tlsProbeFor(9200)
	for name, h := range map[string]func(net.Conn){
		"calla":                            func(c net.Conn) { io.Copy(io.Discard, c) },
		"http400":                          say("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
		"200 sin cluster":                  say("HTTP/1.1 200 OK\r\n\r\n{\"hello\":1}"),
		"401 otro realm":                   say("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"router\"\r\n\r\n"),
		"cierre":                           func(c net.Conn) {},
		"401 realm security sin marcas ES": say("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"security\"\r\n\r\n{\"error\":\"no\"}"),
	} {
		if got := probeAddr(context.Background(), fakeTLS(t, h), p); got != "" {
			t.Errorf("%s confirmó con %q", name, got)
		}
	}
	// A plain TCP server never completes a TLS handshake.
	if got := probeAddr(context.Background(), fake(t, say("HTTP/1.1 200 OK\r\n\r\n{\"cluster_name\":\"x\"}")), p); got != "" {
		t.Errorf("servidor en claro confirmó TLS: %q", got)
	}
}

func TestScanFallsBackToTLSOnlyWhenPlainDoesNotConfirm(t *testing.T) {
	raw, _ := os.ReadFile(filepath.Join("..", "..", "fixtures", "probes", "elasticsearch-tls.bin"))
	srv := fakeTLS(t, say(string(raw)))
	plain := fake(t, say("HTTP/1.1 200 OK\r\nX-Elastic-Product: Elasticsearch\r\n\r\n{\"cluster_name\":\"x\"}"))
	for name, tc := range map[string]struct {
		addr  string
		dials int
	}{"solo TLS": {srv, 3}, "en claro confirma": {plain, 2}} { // scan + probe (+ TLS retry)
		t.Run(name, func(t *testing.T) {
			dials := 0
			old, oc := dialPort, canaryPorts
			canaryPorts = func() []int { return []int{1} }
			dialPort = func(ctx context.Context, _ string, port int) (net.Conn, error) {
				if port != 9200 {
					return nil, io.EOF
				}
				dials++
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", tc.addr)
			}
			t.Cleanup(func() { dialPort, canaryPorts = old, oc })
			infos := []IPInfo{{IP: "203.0.113.9"}}
			scanOwnPorts(context.Background(), infos, DefaultLimits(), func(Event) {})
			if infos[0].Verified[9200] == "" || dials != tc.dials {
				t.Fatalf("verified=%v conexiones=%d", infos[0].Verified, dials)
			}
		})
	}
}

func TestElasticsearchPlainProbeNeedsESMarkerOn401(t *testing.T) {
	p, _ := probeFor(9200)
	if got := probeAddr(context.Background(), fake(t, say("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"security\"\r\n\r\n")), p); got != "" {
		t.Errorf("realm security sin marcas ES confirmó: %q", got)
	}
	raw, _ := os.ReadFile(filepath.Join("..", "..", "fixtures", "probes", "elasticsearch-tls.bin"))
	if got := probeAddr(context.Background(), fake(t, say(string(raw))), p); got == "" {
		t.Error("el 401 real de ES no se confirma en claro")
	}
}
