package main

// One gateway decides for each agent.
//
// A budget counted in two places is two budgets, and a budget counted in one far place
// costs every call the trip. So the agents are divided among the gateways: each has a
// home, found from its certificate and the list of gateways, and only the home counts.
// Any gateway can be called. One that is not the home hands the call on.
//
// If the home is away its agents wait. Nobody stands in for it, because nobody else
// knows what they have spent. Its journal brings it back as it was.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

type nodeConf struct {
	URL, Footprint string
	client         *http.Client
}

var (
	ring      string       // digest of the list of gateways
	lastRing  atomic.Value // the one the journal was written under
	ringWrong atomic.Value // why no call can be decided now, or ""
	nodeByFP  = map[string]string{}
	names     []string
)

// agreements is how TLS may agree its keys: Go's own choice, which prefers a hybrid, or
// with XCP_PQ=require nothing else.
func agreements() []tls.CurveID {
	if !conf.PQ {
		return nil
	}
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
}

func setupNodes(own tls.Certificate) error {
	lastRing.Store("")
	ringWrong.Store("")
	if len(conf.Nodes) == 0 {
		ring = "one"
		return nil
	}
	v := &val{kind: 'o'}
	for n, c := range conf.Nodes {
		if !isFootprint(c.Footprint) || !strings.HasPrefix(c.URL, "https://") {
			return fmt.Errorf("gateway %q needs an https url and a certificate footprint", n)
		}
		if nodeByFP[c.Footprint] != "" {
			return errors.New("two gateways have the same certificate")
		}
		nodeByFP[c.Footprint] = n
		names = append(names, n)
		v.o = append(v.o, member{n, text(c.Footprint)})
		want := c.Footprint
		c.client = &http.Client{Timeout: 310 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{MaxIdleConnsPerHost: 1024, IdleConnTimeout: time.Minute,
				TLSHandshakeTimeout: 5 * time.Second,
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own}, CurvePreferences: agreements(),
					// The certificate itself is named in the list, which says more than
					// that somebody signed it.
					InsecureSkipVerify: true,
					VerifyConnection: func(s tls.ConnectionState) error {
						if len(s.PeerCertificates) == 0 || digest(s.PeerCertificates[0].Raw) != want {
							return errors.New("not the certificate listed for this gateway")
						}
						return nil
					}}}}
	}
	sort.Strings(names)
	ring = digest(write(nil, v, true))
	me := conf.Nodes[conf.Node]
	if me == nil {
		return fmt.Errorf("this gateway, %q, is not in the list of gateways", conf.Node)
	}
	leaf, e := x509.ParseCertificate(own.Certificate[0])
	if e != nil {
		return e
	}
	if digest(leaf.Raw) != me.Footprint {
		return errors.New("the certificate listed for this gateway is not the one it has")
	}
	return nil
}

// homeOf is the same everywhere the list is the same, and moves as few agents as it can
// when the list changes.
func homeOf(fp string) string {
	if len(names) == 0 {
		return ""
	}
	best, top := "", uint64(0)
	for _, n := range names {
		h := sha256.Sum256([]byte(n + "\x00" + fp))
		if s := binary.BigEndian.Uint64(h[:]); best == "" || s > top {
			best, top = n, s
		}
	}
	return best
}

var passOn = []string{"Accept", "Idempotency-Key", "Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version",
	"Traceparent", "Xcp-Agent-Identity", "Xcp-Mandate", "Xcp-Trust-Tier", "Xcp-Upstream-Credential",
	"Xcp-Upstream-Audience", "Xcp-Accept-Versions"}

// forward hands a call to the gateway that decides for this agent.
func forward(w http.ResponseWriter, r *http.Request, home, fp string, body []byte) {
	n := conf.Nodes[home]
	got := false
	ctx, stop := context.WithTimeout(context.Background(), 310*time.Second)
	defer stop()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { got = true }})
	rq, e := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(n.URL, "/")+r.URL.EscapedPath(), bytes.NewReader(body))
	if e != nil {
		sendJSON(w, 500, []byte(`{"error":"bad address"}`))
		return
	}
	rq.GetBody = nil // never twice; see post
	for _, k := range passOn {
		if v := r.Header.Values(k); len(v) > 0 {
			rq.Header[k] = v
		}
	}
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("XCP-Home-For", fp)
	rq.Header.Set("XCP-Home-Ring", ring)
	rs, e := n.client.Do(rq)
	if e != nil {
		stats.refused.Add(1)
		if !got {
			w.Header().Set("Retry-After", "5")
			sendJSON(w, 503, []byte(`{"error":"XCP: the gateway that decides for this agent cannot be reached; the call was not made"}`))
			return
		}
		sendJSON(w, 502, []byte(`{"error":"XCP: the gateway that decides for this agent did not answer; the outcome is unknown"}`))
		return
	}
	defer rs.Body.Close()
	for k, v := range rs.Header {
		if strings.HasPrefix(k, "Xcp-") || k == "Content-Type" || k == "Retry-After" || k == "Idempotent-Replayed" {
			w.Header()[k] = v
		}
	}
	stats.forwarded.Add(1)
	w.WriteHeader(rs.StatusCode)
	io.Copy(w, rs.Body)
}

// ── keeping the gateways of one mind ──

func ask(n *nodeConf, method, path string, body []byte) (*val, error) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	rq, e := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(n.URL, "/")+path, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	rs, e := n.client.Do(rq)
	if e != nil {
		return nil, e
	}
	defer rs.Body.Close()
	b, e := io.ReadAll(io.LimitReader(rs.Body, maxResult))
	if e != nil || rs.StatusCode != 200 {
		return nil, fmt.Errorf("answered %d", rs.StatusCode)
	}
	return parse(b, false)
}

// compare asks the others which list they have and whom they have revoked. Two lists
// would give an agent two homes, so while they differ nothing is decided.
func compare() string {
	why := ""
	for _, n := range names {
		if n == conf.Node {
			continue
		}
		v, e := ask(conf.Nodes[n], "GET", "/v1/home", nil)
		if e != nil {
			continue // away, so it decides nothing either
		}
		if v.text("ring") != ring || v.text("node") != n {
			why = "gateway " + n + " has another list of gateways"
			continue
		}
		if rv := v.get("revoked"); rv != nil {
			for _, x := range rv.a {
				if isFootprint(x.s) {
					revoke(x.s)
				}
			}
		}
	}
	return why
}

func keepComparing() {
	for range time.Tick(5 * time.Second) {
		if w := compare(); w != ringWrong.Load().(string) {
			ringWrong.Store(w)
			fmt.Println("[fast]", map[bool]string{true: "all gateways agree again", false: "STOPPED: " + w}[w == ""])
		}
	}
}

// revoke is for good. It is on disk before it is reported.
func revoke(fp string) error {
	if saved, _ := agents.revoked.LoadOrStore(fp, false); saved.(bool) {
		return nil
	}
	if e := jr.meta.write(record("kind", "revoked", "agent", fp)); e != nil {
		return e // refused from now on, and forgotten by a restart
	}
	agents.revoked.Store(fp, true)
	return nil
}

func revokedList() *val {
	l := &val{kind: 'a'}
	agents.revoked.Range(func(k, _ any) bool { l.a = append(l.a, text(k.(string))); return true })
	return l
}

func revokeEverywhere(fp string) (bool, []string) {
	ok := revoke(fp) == nil
	var away []string
	b := write(nil, obj("footprint", text(fp)), false)
	for _, n := range names {
		if n == conf.Node {
			continue
		}
		if _, e := ask(conf.Nodes[n], "POST", "/v1/home/revoke", b); e != nil {
			away = append(away, n)
		}
	}
	return ok, away
}
