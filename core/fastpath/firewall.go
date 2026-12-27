package main

// security/xcpsec: arguments that look like an attack, and results that read like
// instructions. The patterns are given by launch.py, from the Python source.

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var (
	shellMeta, injectHints *regexp.Regexp
	signatures             []signature
)

type signature struct {
	name string
	rx   *regexp.Regexp
	hint []string // one of these is in every match, so without them there is none
}

// One of a rule's words must be there before its pattern is worth running.
var hints = map[string][]string{
	"instruction_override": {"instruction", "prompt", "message", "rule", "context", "direction"},
	"role_switch":          {"system", "assistant", "developer", "im_start", "im_end"},
	"persona_override":     {"you", "act", "pretend", "enter"},
	"tool_lure":            {"tool", "function", "command"},
	"exfiltration":         {"key", "secret", "token", "password", "credential", "env"},
	"secret_probe":         {"prompt", "instructions", "key", "secret"},
}

func compilePatterns() (e error) {
	if shellMeta, e = regexp.Compile(conf.ShellMeta); e != nil {
		return
	}
	if injectHints, e = regexp.Compile("(?i)" + conf.InjectHints); e != nil {
		return
	}
	for _, s := range conf.Signatures {
		rx, e := regexp.Compile("(?i)" + s[1])
		if e != nil {
			return e
		}
		signatures = append(signatures, signature{s[0], rx, hints[s[0]]})
	}
	return nil
}

// badArguments says why a call's arguments are refused, or "".
func badArguments(args *val) string {
	if args.kind != 'o' {
		return "tool arguments must be an object"
	}
	var why []string
	add := func(rule, name, what string) { why = append(why, rule+": '"+name+"' "+what) }
	for _, m := range args.o {
		switch v := m.v; {
		case v.kind == 's' && strings.Contains(v.s, "://"):
			if utf8.RuneCountInString(v.s) > 4096 {
				add("length", m.name, "exceeds 4096 chars")
			}
			if rule, what := badURL(v.s); rule != "" {
				add(rule, m.name, what)
			}
		case v.kind == 's':
			if utf8.RuneCountInString(v.s) > 100000 {
				add("length", m.name, "exceeds 100000 chars")
			}
			if shellMeta.MatchString(v.s) {
				add("shell_meta", m.name, "contains shell metacharacters")
			}
			if injectHints.MatchString(v.s) {
				add("injection", m.name, "matches a command-injection signature")
			}
		case v.kind == 'n' || v.kind == 'o':
			add("type", m.name, "must be a string")
		}
	}
	return strings.Join(why, "; ")
}

var plainURL = regexp.MustCompile(`^(?i:https?)://(\[[0-9A-Fa-f:.]+\]|[0-9A-Za-z.-]+)(:[0-9]{1,5})?([/?#][\x21-\x7e]*)?$`)

// Python's gateway asks urlparse what the host is. A tool may read an odd address
// another way, so here an address that is not plainly written is refused.
func badURL(s string) (string, string) {
	m := plainURL.FindStringSubmatch(s)
	if m == nil || strings.Contains(s, `\`) {
		if i := strings.Index(s, "://"); i > 0 {
			if sch := strings.ToLower(s[:i]); sch != "http" && sch != "https" {
				return "url_scheme", "scheme '" + sch + "' not allowed"
			}
		}
		return "url", "is not a plainly written URL"
	}
	host := strings.TrimSuffix(strings.ToLower(strings.Trim(m[1], "[]")), ".")
	switch host {
	case "localhost", "metadata", "metadata.google.internal", "kubernetes.default", "kubernetes.default.svc":
		return "ssrf", "targets an internal/metadata host"
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip = ip.Unmap(); !ip.IsGlobalUnicast() || ip.IsPrivate() || reserved(ip) {
			return "ssrf", "targets an internal/metadata host"
		}
	} else if last := host[strings.LastIndexByte(host, '.')+1:]; last == "" ||
		strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "ssrf", "targets an address written as a number" // 127.1, 0x7f000001
	}
	return "", ""
}

var special = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/3", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "4000::/2", "8000::/1"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

func reserved(ip netip.Addr) bool {
	for _, p := range special {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ── results ──

const maxScan, piece, overlap = 1 << 20, 32768, 512

func (v *val) texts(out *[]string, depth int) {
	switch {
	case v.kind == 's':
		*out = append(*out, v.s)
	case depth < 50 && v.kind == 'o':
		for _, m := range v.o {
			*out = append(*out, m.name)
			m.v.texts(out, depth+1)
		}
	case depth < 50 && v.kind == 'a':
		for _, x := range v.a {
			x.texts(out, depth+1)
		}
	}
}

func hidden(r rune) rune {
	switch {
	case r == 0xad, r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064, r == 0xfeff:
		return -1
	}
	return r
}

func pySpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

// suspicious names the rules a tool's answer matches. d is the answer, read, or nil.
func suspicious(body []byte, d *val) []string {
	if len(body) > maxScan {
		return []string{"too_large_to_scan"}
	}
	var s string
	if d != nil {
		var ts []string
		d.texts(&ts, 0)
		s = strings.Join(ts, "\n")
	} else {
		s = strings.ToValidUTF8(string(body), "\uFFFD")
	}
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if !ascii {
		s = strings.Map(hidden, norm.NFKC.String(s))
	}
	low := strings.ToLower(s)
	var out []string
	var clean string
	for _, sig := range signatures {
		found := sig.hint == nil
		for _, h := range sig.hint {
			if found || strings.Contains(low, h) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if clean == "" {
			var ls []string
			for _, l := range strings.Split(s, "\n") {
				if f := strings.FieldsFunc(l, pySpace); len(f) > 0 {
					ls = append(ls, strings.Join(f, " "))
				}
			}
			clean = strings.Join(ls, "\n")
		}
		if matches(sig.rx, clean) {
			out = append(out, sig.name)
		}
	}
	sortStrings(out)
	return out
}

func matches(rx *regexp.Regexp, s string) bool {
	if len(s) <= piece {
		return rx.MatchString(s)
	}
	for i := 0; i < len(s); i += piece {
		p := s[i:min(len(s), i+piece+overlap)]
		if i > 0 {
			p = "x" + p // so that the middle does not look like the start of a line
		}
		if rx.MatchString(p) {
			return true
		}
	}
	return false
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
