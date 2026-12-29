package main

// The client and the tool of bench/quic.py. Not a test: skipped unless that runs it.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type poorPlan struct {
	TCP, QUIC, CA, Cert, Key, Listen string
	Headers                          map[string]string
	Body, Only                       string
	Cold, Rounds, Parallel           int
}

func TestPoorNetwork(t *testing.T) {
	var p poorPlan
	if json.Unmarshal([]byte(os.Getenv("XCP_POOR")), &p) != nil {
		t.Skip("run by bench/quic.py")
	}
	if p.Listen != "" {
		answer := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`)
		t.Fatal(http.ListenAndServe(p.Listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.Write(answer)
		})))
	}
	one, e := tls.LoadX509KeyPair(p.Cert, p.Key)
	if e != nil {
		t.Fatal(e)
	}
	pem, _ := os.ReadFile(p.CA)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	tc := &tls.Config{Certificates: []tls.Certificate{one}, RootCAs: pool, ServerName: "localhost"}

	byTCP := func() (http.RoundTripper, func()) {
		tr := &http.Transport{TLSClientConfig: tc.Clone(), MaxIdleConnsPerHost: 1000,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", p.TCP)
			}}
		return tr, tr.CloseIdleConnections
	}
	tokens := quic.NewLRUTokenStore(1, 1000)
	byQUIC := func(known bool) func() (http.RoundTripper, func()) {
		return func() (http.RoundTripper, func()) {
			c := &quic.Config{}
			if known {
				c.TokenStore = tokens
			}
			udp, e := net.ListenPacket("udp", ":0")
			if e != nil {
				t.Fatal(e)
			}
			from := &quic.Transport{Conn: udp}
			to, _ := net.ResolveUDPAddr("udp", p.QUIC)
			tr := &http3.Transport{TLSClientConfig: tc.Clone(), QUICConfig: c,
				Dial: func(ctx context.Context, _ string, tc *tls.Config, c *quic.Config) (*quic.Conn, error) {
					return from.Dial(ctx, to, tc, c)
				}}
			return tr, func() { tr.Close(); from.Close(); udp.Close() }
		}
	}
	failed := 0
	var mu sync.Mutex
	call := func(c http.RoundTripper) float64 {
		r, _ := http.NewRequest("POST", "https://localhost/v1/a2t/call", bytes.NewReader([]byte(p.Body)))
		for k, v := range p.Headers {
			r.Header.Set(k, v)
		}
		t0 := time.Now()
		a, e := (&http.Client{Transport: c, Timeout: 30 * time.Second}).Do(r)
		if e == nil {
			_, e = io.Copy(io.Discard, a.Body)
			a.Body.Close()
		}
		if e != nil || a.StatusCode != 200 {
			mu.Lock()
			failed++
			mu.Unlock()
		}
		return float64(time.Since(t0).Microseconds()) / 1000
	}
	out := map[string]any{}
	say := func(name string, ms []float64) {
		sort.Float64s(ms)
		at := func(q float64) float64 { return ms[min(len(ms)-1, int(q*float64(len(ms))))] }
		out[name] = map[string]any{"n": len(ms), "p50": at(.5), "p95": at(.95), "p99": at(.99), "max": ms[len(ms)-1]}
	}
	cold := func(name string, connect func() (http.RoundTripper, func())) {
		ms := []float64{}
		var wait sync.WaitGroup
		for range 10 { // ten at a time, or a poor network takes all day
			wait.Go(func() {
				for range p.Cold / 10 {
					c, stop := connect()
					x := call(c)
					stop()
					mu.Lock()
					ms = append(ms, x)
					mu.Unlock()
				}
			})
		}
		wait.Wait()
		say(name, ms)
	}
	busy := func(name string, connect func() (http.RoundTripper, func())) {
		c, stop := connect()
		defer stop()
		ms := []float64{}
		for i := range p.Rounds + 1 {
			got := make([]float64, p.Parallel)
			var wait sync.WaitGroup
			for j := range got {
				wait.Go(func() { got[j] = call(c) })
			}
			wait.Wait()
			if i > 0 { // the first round opens the connections
				ms = append(ms, got...)
			}
		}
		say(name, ms)
	}
	if p.Cold > 0 {
		cold("new connection, TCP", byTCP)
		cold("new connection, QUIC", byQUIC(false))
		c, stop := byQUIC(true)()
		call(c) // and is given a token
		stop()
		cold("new connection, QUIC, been here before", byQUIC(true))
	}
	if p.Only != "quic" {
		busy("open connections, TCP", byTCP)
	}
	if p.Only != "tcp" {
		busy("open connection, QUIC", byQUIC(false))
	}
	out["failed"] = failed
	b, _ := json.Marshal(out)
	os.Stdout.Write(append(append([]byte("RESULT "), b...), '\n'))
}
