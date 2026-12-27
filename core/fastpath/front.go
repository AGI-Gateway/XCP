package main

// protocol/mcp_front.py: what an ordinary MCP client says, and hears back.

import (
	"fmt"
	"net/http"
	"strings"
)

const notVerified = -32010

type refused struct {
	code   int
	why    string
	status int
	id     *val
	data   *val
}

type message struct {
	method, retryKey string
	id               *val // nil for a notification
	params           *val
	modern           bool
}

func readMessage(h http.Header, body *val) (*message, *refused) {
	for _, k := range []string{"Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name"} {
		if len(h.Values(k)) > 1 {
			return nil, &refused{-32020, k + " is given twice", 400, nil, nil}
		}
	}
	id, method := body.get("id"), body.text("method")
	if id.null() {
		id = nil
	}
	if body.kind != 'o' || body.text("jsonrpc") != "2.0" || method == "" ||
		id != nil && id.kind != 's' && id.kind != 'i' && id.kind != 'd' {
		return nil, &refused{-32600, "expected one JSON-RPC 2.0 request", 400, nil, nil}
	}
	if a := h.Get("Accept"); a != "" && !strings.Contains(a, "application/json") &&
		!strings.Contains(a, "application/*") && !strings.Contains(a, "*/*") {
		return nil, &refused{-32600, "answers are application/json; accept them", 406, id, nil}
	}
	p := body.get("params")
	if p.null() {
		p = &val{kind: 'o'}
	}
	if p.kind != 'o' {
		return nil, &refused{-32602, "params must be an object", 400, id, nil}
	}
	meta := p.get("_meta")
	said := h.Get("Mcp-Protocol-Version")
	isModern := meta.get(vVersion) != nil || said != "" && !isLegacy(said)
	if isModern && id != nil {
		if in := meta.get(vVersion); said == "" || in != nil && in.s != said {
			return nil, &refused{-32020, "MCP-Protocol-Version does not match the body", 400, id, nil}
		}
		if said != modern {
			vs := &val{kind: 'a', a: []*val{text(modern)}}
			for _, v := range legacyVersions {
				vs.a = append(vs.a, text(v))
			}
			return nil, &refused{-32022, "Unsupported protocol version", 400, id,
				obj("supported", vs, "requested", text(said))}
		}
		if c := meta.get(vCaps); meta.get(vVersion) == nil || c == nil || c.kind != 'o' {
			return nil, &refused{-32602, "_meta needs " + vVersion + " and " + vCaps, 400, id, nil}
		}
	}
	if m := h.Get("Mcp-Method"); m != method && (m != "" || isModern && id != nil) {
		return nil, &refused{-32020, "Mcp-Method does not match the body", 400, id, nil}
	}
	if n := named[method]; n != "" && (isModern || len(h.Values("Mcp-Name")) > 0) {
		v := p.get(n)
		if s, ok := headerText(h.Get("Mcp-Name")); !ok || v == nil || v.kind != 's' || s != v.s ||
			len(h.Values("Mcp-Name")) == 0 {
			return nil, &refused{-32020, "Mcp-Name does not match the body", 400, id, nil}
		}
	}
	key := meta.get("xcp/idempotency-key")
	if key != nil && key.kind != 's' {
		return nil, &refused{-32602, "xcp/idempotency-key must be text", 400, id, nil}
	}
	return &message{method: method, retryKey: meta.text("xcp/idempotency-key"), id: id, params: p, modern: isModern}, nil
}

func sendJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

func (r *refused) send(w http.ResponseWriter) {
	e := obj("code", num(int64(r.code)), "message", text(r.why))
	if r.data != nil {
		e.o = append(e.o, member{"data", r.data})
	}
	sendJSON(w, r.status, write(nil, obj("jsonrpc", text("2.0"), "id", r.id, "error", e), false))
}

func (m *message) result(body *val) []byte {
	if m.modern {
		extra := obj("resultType", text("complete"))
		if m.method != "tools/call" {
			extra.o = append(extra.o, member{"ttlMs", num(60000)}, member{"cacheScope", text("private")},
				member{"_meta", obj(vServer, info)})
		}
		body = &val{kind: 'o', o: append(extra.o, body.o...)}
	}
	return write(nil, obj("jsonrpc", text("2.0"), "id", m.id, "result", body), false)
}

func (m *message) hello() []byte {
	tools := obj("tools", &val{kind: 'o'})
	switch m.method {
	case "ping":
		return write(nil, obj("jsonrpc", text("2.0"), "id", m.id, "result", &val{kind: 'o'}), false)
	case "server/discover":
		vs := &val{kind: 'a', a: []*val{text(modern)}}
		for _, v := range legacyVersions {
			vs.a = append(vs.a, text(v))
		}
		return m.result(obj("supportedVersions", vs, "capabilities", tools))
	}
	v := m.params.text("protocolVersion")
	if !isLegacy(v) {
		v = legacyVersions[0]
	}
	return write(nil, obj("jsonrpc", text("2.0"), "id", m.id, "result",
		obj("protocolVersion", text(v), "capabilities", tools, "serverInfo", info)), false)
}

// decision is what became of a call, before it is put in the words of either endpoint.
type decision struct {
	status  int
	body    []byte // what the tool said
	read    *val   // the same, read; nil if it is not JSON
	err     string // or why there is nothing from the tool
	reason  string
	retry   int
	replay  bool
	warning []string
}

func (d *decision) headers(h http.Header) {
	if d.retry > 0 {
		h.Set("Retry-After", fmt.Sprint(d.retry))
	}
	if d.replay {
		h.Set("Idempotent-Replayed", "true")
	}
	if len(d.warning) > 0 {
		h.Set("XCP-Content-Warning", strings.Join(d.warning, ","))
	}
}

func (d *decision) refusal() *val {
	b := obj("error", text(d.err))
	if d.reason != "" {
		b.o = append(b.o, member{"reason", text(d.reason)})
	}
	return b
}

// plain answers /v1/a2t/call.
func (d *decision) plain(w http.ResponseWriter) {
	d.headers(w.Header())
	if d.err != "" {
		sendJSON(w, d.status, write(nil, d.refusal(), false))
		return
	}
	sendJSON(w, d.status, d.body)
}

// answer answers an MCP client. A refusal is a tool result, because that is what the
// model reads.
func (m *message) answer(w http.ResponseWriter, d *decision) {
	d.headers(w.Header())
	if d.err == "" && d.read != nil {
		res, er := d.read.get("result"), d.read.get("error")
		if d.read.text("jsonrpc") == "2.0" && (res != nil || er != nil) {
			out := obj("jsonrpc", text("2.0"), "id", m.id)
			if res != nil {
				if m.modern && res.kind == 'o' && res.get("resultType") == nil {
					res = &val{kind: 'o', o: append([]member{{"resultType", text("complete")}}, res.o...)}
				}
				out.o = append(out.o, member{"result", res})
			} else {
				out.o = append(out.o, member{"error", er})
			}
			sendJSON(w, d.status, write(nil, out, false))
			return
		}
	}
	why := d.err
	if why == "" {
		why = fmt.Sprintf("the tool server answered %d", d.status)
		d.err = why
	}
	if d.reason != "" {
		why += ": " + d.reason
	}
	if d.retry > 0 {
		why += fmt.Sprintf(" Try again in %d seconds.", d.retry)
	}
	ref := d.refusal()
	ref.o = append([]member{{"status", num(int64(d.status))}}, ref.o...)
	sendJSON(w, 200, m.result(obj("content", &val{kind: 'a', a: []*val{obj("type", text("text"), "text", text(why))}},
		"isError", &val{kind: 't'}, "_meta", obj("xcp/refusal", ref))))
}
