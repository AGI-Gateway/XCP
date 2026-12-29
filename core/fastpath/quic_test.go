package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// forQUIC is a CA, a gateway on a free port, and what a client of it needs.
func forQUIC(t *testing.T, h http.HandlerFunc) (*quicDoor, *tls.Config) {
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		BasicConstraintsValid: true, NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	cd, _ := x509.CreateCertificate(rand.Reader, ca, ca, &ck.PublicKey, ck)
	ca, _ = x509.ParseCertificate(cd)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour)}, ca, &k.PublicKey, ck)
	one := tls.Certificate{Certificate: [][]byte{d, cd}, PrivateKey: k}
	conf = config{MaxConnections: 100, HeaderTimeout: 5, BodyTimeout: 5}
	q, e := listenQUIC("127.0.0.1:0", one, pool, h)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		q.stop(ctx)
		if n := room.held(); n != 0 {
			t.Errorf("%d connections are still counted", n)
		}
	})
	return q, &tls.Config{Certificates: []tls.Certificate{one}, RootCAs: pool, ServerName: "localhost",
		NextProtos: []string{"h3"}, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
}

func TestQUICCallLongerThanTheIdleLimit(t *testing.T) {
	was := quicIdle
	quicIdle = time.Second
	defer func() { quicIdle = was }()
	q, tc := forQUIC(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		w.Write([]byte("done"))
	})
	tr := &http3.Transport{TLSClientConfig: tc, Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		return quic.DialAddr(ctx, q.udp.LocalAddr().String(), tc, qc)
	}}
	defer tr.Close()
	r, e := (&http.Client{Transport: tr}).Post("https://localhost/", "", strings.NewReader("{}"))
	if e != nil {
		t.Fatal("the connection was dropped in the middle of a call: ", e)
	}
	if b, _ := io.ReadAll(r.Body); string(b) != "done" {
		t.Fatal(string(b))
	}
	r.Body.Close()
	// And with nothing more to ask, it goes.
	for i := 0; room.held() > 0; i++ {
		if i > 40 {
			t.Fatal("an idle connection was kept")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestQUICHasNoEarlyDataAndNoResumption(t *testing.T) {
	var early, resumed, calls atomic.Int32
	q, tc := forQUIC(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !r.TLS.HandshakeComplete {
			early.Add(1)
		}
		if r.TLS.DidResume {
			resumed.Add(1)
		}
	})
	udp, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	from := &quic.Transport{Conn: udp}
	defer from.Close()
	for range 4 {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		c, e := from.DialEarly(ctx, q.udp.LocalAddr(), tc, &quic.Config{TokenStore: quic.NewLRUTokenStore(1, 4)})
		if e != nil {
			t.Fatal(e)
		}
		h := (&http3.Transport{TLSClientConfig: tc}).NewClientConn(c)
		r, _ := http.NewRequestWithContext(ctx, "POST", "https://localhost/", strings.NewReader("{}"))
		if _, e = h.RoundTrip(r); e != nil {
			t.Fatal(e)
		}
		if s := c.ConnectionState(); s.Used0RTT || s.TLS.DidResume {
			t.Error("a client was able to come back without showing its key")
		}
		time.Sleep(50 * time.Millisecond) // for a ticket, if there were one
		c.CloseWithError(0, "")
		stop()
	}
	if calls.Load() != 4 || early.Load()+resumed.Load() != 0 {
		t.Error(calls.Load(), early.Load(), resumed.Load())
	}
}

// The Internet-Draft binds a connection to the tls-exporter value of RFC 9266. Two
// implementations that share no code have to arrive at the same one.
func TestQUICChannelValue(t *testing.T) {
	python := os.Getenv("XCP_PYTHON")
	if python == "" {
		t.Skip("run by tests/test_quic.py")
	}
	_, tc := forQUIC(t, func(http.ResponseWriter, *http.Request) {})
	leaf := tc.Certificates[0]
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[1]}), 0o600)
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		l, e := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: tc.Certificates,
			NextProtos: []string{"xcp-00"}}, &quic.Config{Versions: []quic.Version{v}})
		if e != nil {
			t.Fatal(e)
		}
		ours := make(chan string, 1)
		go func() {
			c, e := l.Accept(context.Background())
			if e != nil {
				return
			}
			s := c.ConnectionState().TLS
			b, _ := s.ExportKeyingMaterial("EXPORTER-Channel-Binding", nil, 32)
			ours <- hex.EncodeToString(b)
			if s, e := c.AcceptStream(context.Background()); e == nil {
				s.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		out, e := exec.Command(python, "../../rfc/xcp_quic.py", "channel", "127.0.0.1", port, ca, "xcp-00").CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %s %v", v, out, e)
		}
		if theirs, o := strings.TrimSpace(string(out)), <-ours; theirs != o || len(o) != 64 {
			t.Errorf("%s: %s and %s", v, theirs, o)
		}
		l.Close()
	}
}
