package main

// protocol/mcp_client.py: call a tool on an MCP server of any revision, once.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	modern     = "2026-07-28"
	acceptBoth = "application/json, text/event-stream"
	vVersion   = "io.modelcontextprotocol/protocolVersion"
	vClient    = "io.modelcontextprotocol/clientInfo"
	vCaps      = "io.modelcontextprotocol/clientCapabilities"
	vServer    = "io.modelcontextprotocol/serverInfo"
	codeHeader = "-32020"
	codeVer    = "-32022"
	maxResult  = 64 << 20
)

var (
	legacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}
	named          = map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
	info           = obj("name", text("xcp-gateway"), "version", text("0.4.0"))
	plainValue     = regexp.MustCompile(`^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$`)
	codedValue     = regexp.MustCompile(`(?s)^=\?base64\?(.*)\?=$`)
	fieldName      = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
)

func isLegacy(v string) bool {
	return v == legacyVersions[0] || v == legacyVersions[1] || v == legacyVersions[2]
}

func headerValue(s string) string {
	if plainValue.MatchString(s) && !codedValue.MatchString(s) {
		return s
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

func headerText(s string) (string, bool) {
	m := codedValue.FindStringSubmatch(s)
	if m == nil {
		return s, true
	}
	b, e := base64.StdEncoding.Strict().DecodeString(m[1])
	return string(b), e == nil && utf8.Valid(b)
}

func paramHeaders(schema, args *val, h http.Header, depth int) {
	props := schema.get("properties")
	if props == nil || props.kind != 'o' || args == nil || args.kind != 'o' || depth > 16 {
		return
	}
	for _, p := range props.o {
		v := args.get(p.name)
		if v.null() || p.v.kind != 'o' {
			continue
		}
		if tag := p.v.text("x-mcp-header"); fieldName.MatchString(tag) {
			switch v.kind {
			case 's', 'i':
				h.Set("Mcp-Param-"+tag, headerValue(v.s))
			case 't':
				h.Set("Mcp-Param-"+tag, "true")
			case 'f':
				h.Set("Mcp-Param-"+tag, "false")
			}
		}
		paramHeaders(p.v, v, h, depth+1)
	}
}

// notSent is a failure before anything of the call left.
type notSent struct{ why string }

func (e notSent) Error() string { return e.why }

type reply struct {
	status  int
	stream  bool
	body    []byte
	session string
}

var client = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConns:        8192, MaxIdleConnsPerHost: 2048, IdleConnTimeout: 30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	},
}

func post(ctx context.Context, url string, body []byte, h http.Header) (*reply, error) {
	got := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { got = true }})
	rq, e := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if e != nil {
		return nil, notSent{e.Error()}
	}
	// Go sends a request again by itself when a connection fails and the request has an
	// Idempotency-Key, on the word of a header the tool may never have heard of. It can
	// only do that if it can have the body a second time.
	rq.GetBody = nil
	rq.Header = h
	rq.Header.Set("Content-Type", "application/json")
	rs, e := client.Do(rq)
	if e != nil {
		if !got {
			return nil, notSent{"cannot connect: " + rootCause(e)}
		}
		return nil, errors.New(rootCause(e))
	}
	defer rs.Body.Close()
	b, e := io.ReadAll(io.LimitReader(rs.Body, maxResult+1))
	if e != nil {
		return nil, e
	}
	if len(b) > maxResult {
		return nil, errors.New("the answer is too large")
	}
	return &reply{rs.StatusCode, strings.HasPrefix(strings.ToLower(rs.Header.Get("Content-Type")), "text/event-stream"),
		b, rs.Header.Get("Mcp-Session-Id")}, nil
}

func rootCause(e error) string {
	for {
		u := errors.Unwrap(e)
		if u == nil {
			return e.Error()
		}
		e = u
	}
}

// answer finds the JSON-RPC answer in a reply, or nil.
func (r *reply) answer(id int64) *val {
	if !r.stream {
		if v, e := parse(r.body, true); e == nil && v.kind == 'o' {
			return v
		}
		return nil
	}
	s := strings.ReplaceAll(string(r.body), "\r\n", "\n")
	for _, ev := range strings.Split(s, "\n\n") {
		var data []string
		for _, l := range strings.Split(ev, "\n") {
			if d, ok := strings.CutPrefix(l, "data:"); ok {
				data = append(data, strings.TrimPrefix(d, " "))
			}
		}
		if len(data) == 0 {
			continue
		}
		v, e := parse([]byte(strings.Join(data, "\n")), true)
		if e != nil || v.kind != 'o' {
			continue
		}
		if n, ok := v.get("id").whole(); ok && n == id && (v.get("result") != nil || v.get("error") != nil) {
			return v
		}
	}
	return nil
}

func errorCode(v *val) string {
	if c := v.get("error").get("code"); c != nil {
		return c.s
	}
	return ""
}

type session struct {
	version, id string
	mu          sync.Mutex
	used        int64
}

type kindOf struct {
	at   time.Time
	kind string
}

type upstreams struct {
	sync.Mutex
	kinds    map[string]kindOf
	sessions map[string]*session
	schemas  map[string]*val
	asking   map[string]*sync.Mutex
}

var up = &upstreams{kinds: map[string]kindOf{}, sessions: map[string]*session{},
	schemas: map[string]*val{}, asking: map[string]*sync.Mutex{}}

func (u *upstreams) one(key string) *sync.Mutex {
	u.Lock()
	defer u.Unlock()
	if len(u.asking) > 20000 {
		for k, m := range u.asking {
			if m.TryLock() {
				m.Unlock()
				delete(u.asking, k)
			}
		}
	}
	m := u.asking[key]
	if m == nil {
		m = &sync.Mutex{}
		u.asking[key] = m
	}
	return m
}

func rpc(id int64, method string, params *val) []byte {
	b := append(strconv.AppendInt([]byte(`{"jsonrpc":"2.0","id":`), id, 10), `,"method":`...)
	b = append(quote(b, method, false), `,"params":`...)
	return append(write(b, params, false), '}')
}

func withMeta(p *val) *val {
	out := &val{kind: 'o'}
	for _, m := range p.o {
		if m.name != "_meta" {
			out.o = append(out.o, m)
		}
	}
	out.o = append(out.o, member{"_meta", obj(vVersion, text(modern), vClient, info, vCaps, &val{kind: 'o'})})
	return out
}

func modernHeaders(method string, p *val, extra http.Header) http.Header {
	h := extra.Clone()
	h.Set("Accept", acceptBoth)
	h.Set("MCP-Protocol-Version", modern)
	h.Set("Mcp-Method", method)
	if n := named[method]; n != "" {
		h.Set("Mcp-Name", headerValue(p.text(n)))
	}
	return h
}

func legacyHeaders(s *session, extra http.Header) http.Header {
	h := extra.Clone()
	h.Set("Accept", acceptBoth)
	h.Set("MCP-Protocol-Version", s.version)
	if s.id != "" {
		h.Set("Mcp-Session-Id", s.id)
	}
	return h
}

// request sends one request and returns the answer with id 1.
func (u *upstreams) request(ctx context.Context, url, method string, params *val, extra http.Header, who string) (int, []byte, *val, error) {
	quiet := extra.Clone()
	quiet.Del("Idempotency-Key") // the key stands for this request, not for questions before it
	kind, e := u.speaks(ctx, url, quiet)
	if e != nil {
		return 0, nil, nil, e
	}
	var r *reply
	id := int64(1)
	switch kind {
	case "modern":
		r, e = u.modern(ctx, url, method, params, extra, quiet)
	case "legacy":
		r, id, e = u.legacy(ctx, url, method, params, extra, quiet, who)
	default:
		h := extra.Clone()
		h.Set("Accept", acceptBoth)
		r, e = post(ctx, url, rpc(1, method, params), h)
	}
	if e != nil {
		return 0, nil, nil, e
	}
	v := r.answer(id)
	if v == nil {
		if r.status >= 400 || !r.stream {
			return r.status, r.body, nil, nil
		}
		return 0, nil, nil, errors.New("the server's answer has no response in it")
	}
	if id == 1 && !r.stream {
		return r.status, r.body, v, nil
	}
	for i := range v.o {
		if v.o[i].name == "id" {
			v.o[i].v = num(1)
		}
	}
	return r.status, write(nil, v, false), v, nil
}

func (u *upstreams) known(url string) string {
	u.Lock()
	defer u.Unlock()
	if k, ok := u.kinds[url]; ok && time.Since(k.at) < time.Hour {
		return k.kind
	}
	return ""
}

func (u *upstreams) speaks(ctx context.Context, url string, extra http.Header) (string, error) {
	if k := u.known(url); k != "" {
		return k, nil
	}
	m := u.one(url)
	m.Lock()
	defer m.Unlock()
	if k := u.known(url); k != "" {
		return k, nil
	}
	kind, e := u.ask(ctx, url, extra)
	if e != nil {
		var n notSent
		if errors.As(e, &n) {
			return "", n
		}
		return "", notSent{e.Error()}
	}
	if kind == "" {
		return "plain", nil
	}
	u.Lock()
	u.kinds[url] = kindOf{time.Now(), kind}
	u.Unlock()
	return kind, nil
}

func (u *upstreams) ask(ctx context.Context, url string, extra http.Header) (string, error) {
	p := &val{kind: 'o'}
	r, e := post(ctx, url, rpc(1, "server/discover", withMeta(p)), modernHeaders("server/discover", p, extra))
	if e != nil {
		return "", e
	}
	if r.status >= 500 && r.status != 501 {
		return "", notSent{fmt.Sprintf("it answered %d when asked what it speaks", r.status)}
	}
	if vs := r.answer(1).get("result").get("supportedVersions"); vs != nil {
		for _, x := range vs.a {
			if x.s == modern {
				return "modern", nil
			}
		}
	}
	r, v, e := initialize(ctx, url, extra)
	switch {
	case e != nil:
		return "", e
	case r.status == 401 || r.status == 403 || r.status == 429:
		return "", nil // it would not say to this caller; learn nothing
	case v.get("result").text("protocolVersion") != "":
		return "legacy", nil
	}
	return "plain", nil
}

func initialize(ctx context.Context, url string, extra http.Header) (*reply, *val, error) {
	h := extra.Clone()
	h.Set("Accept", acceptBoth)
	r, e := post(ctx, url, rpc(1, "initialize", obj("protocolVersion", text(legacyVersions[0]),
		"capabilities", &val{kind: 'o'}, "clientInfo", info)), h)
	if e != nil {
		return nil, nil, e
	}
	if r.status >= 300 {
		return r, nil, nil
	}
	return r, r.answer(1), nil
}

func (u *upstreams) modern(ctx context.Context, url, method string, params *val, extra, quiet http.Header) (*reply, error) {
	key := url + "\x00" + params.text("name")
	u.Lock()
	schema := u.schemas[key]
	u.Unlock()
	for try := 0; ; try++ {
		h := modernHeaders(method, params, extra)
		if schema != nil && method == "tools/call" {
			paramHeaders(schema, params.get("arguments"), h, 0)
		}
		r, e := post(ctx, url, rpc(1, method, withMeta(params)), h)
		if e != nil {
			return nil, e
		}
		if r.status < 400 {
			return r, nil
		}
		code := errorCode(r.answer(1))
		if code == codeVer {
			u.Lock()
			delete(u.kinds, url)
			u.Unlock()
		}
		if try > 0 || method != "tools/call" || code != codeHeader {
			return r, nil
		}
		// It wants an argument repeated in a header, and refused to run without.
		tools, e := u.list(ctx, url, quiet, "", true)
		if e != nil {
			return r, nil
		}
		schema = nil
		for _, t := range tools {
			if t.text("name") == params.text("name") {
				schema = t.get("inputSchema")
			}
		}
		if schema == nil {
			return r, nil
		}
		u.Lock()
		if len(u.schemas) > 5000 {
			clear(u.schemas)
		}
		u.schemas[key] = schema
		u.Unlock()
	}
}

func (u *upstreams) legacy(ctx context.Context, url, method string, params *val, extra, quiet http.Header, who string) (*reply, int64, error) {
	key := url + "\x00" + who
	for try := 0; ; try++ {
		s, e := u.session(ctx, key, url, quiet)
		if e != nil {
			return nil, 0, e
		}
		s.mu.Lock()
		s.used++
		id := s.used + 1
		s.mu.Unlock()
		r, e := post(ctx, url, rpc(id, method, params), legacyHeaders(s, extra))
		if e != nil {
			return nil, 0, e
		}
		if try > 0 || s.id == "" || r.status != 400 && r.status != 404 {
			return r, id, nil
		}
		u.Lock() // the server has forgotten the session, so it cannot have run this
		if u.sessions[key] == s {
			delete(u.sessions, key)
		}
		u.Unlock()
	}
}

func (u *upstreams) session(ctx context.Context, key, url string, extra http.Header) (*session, error) {
	u.Lock()
	s := u.sessions[key]
	u.Unlock()
	if s != nil {
		return s, nil
	}
	m := u.one(key)
	m.Lock()
	defer m.Unlock()
	u.Lock()
	s = u.sessions[key]
	u.Unlock()
	if s != nil {
		return s, nil
	}
	r, v, e := initialize(ctx, url, extra)
	if e != nil {
		return nil, notSent{e.Error()}
	}
	ver := v.get("result").text("protocolVersion")
	if !isLegacy(ver) {
		u.Lock()
		delete(u.kinds, url)
		u.Unlock()
		return nil, notSent{fmt.Sprintf("it did not agree on a version (HTTP %d)", r.status)}
	}
	s = &session{version: ver, id: r.session}
	if _, e = post(ctx, url, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), legacyHeaders(s, extra)); e != nil {
		return nil, notSent{e.Error()}
	}
	u.Lock()
	if len(u.sessions) >= 50000 {
		for k := range u.sessions {
			delete(u.sessions, k)
			break
		}
	}
	u.sessions[key] = s
	u.Unlock()
	return s, nil
}

// list is every tool a server has, or an error.
func (u *upstreams) list(ctx context.Context, url string, extra http.Header, who string, isModern bool) ([]*val, error) {
	var out []*val
	cursor, size := "", 0
	for page := 0; page < 50; page++ {
		p := &val{kind: 'o'}
		if cursor != "" {
			p = obj("cursor", text(cursor))
		}
		var status int
		var v *val
		if isModern {
			r, e := post(ctx, url, rpc(1, "tools/list", withMeta(p)), modernHeaders("tools/list", p, extra))
			if e != nil {
				return nil, e
			}
			status, v, size = r.status, r.answer(1), size+len(r.body)
		} else {
			st, b, x, e := u.request(ctx, url, "tools/list", p, extra, who)
			if e != nil {
				return nil, e
			}
			status, v, size = st, x, size+len(b)
		}
		ts := v.get("result").get("tools")
		if status != 200 || ts == nil || ts.kind != 'a' || size > 5<<20 || len(out) > 5000 {
			return nil, fmt.Errorf("tools/list answered %d, %d bytes", status, size)
		}
		out = append(out, ts.a...)
		if cursor = v.get("result").text("nextCursor"); cursor == "" {
			return out, nil
		}
	}
	return nil, errors.New("tools/list never ends")
}
