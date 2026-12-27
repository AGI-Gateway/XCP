package main

// JSON as the Python gateway reads and writes it, because both hash what they write.
//
// Arguments are read strictly. Two members with one name, or text that is not valid,
// is read one way by one program and another way by the next, so what was checked
// would not be what runs. What a tool answers is read leniently: it has happened.

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type member struct {
	name string
	v    *val
}

// kind: n null, t true, f false, i integer, d float, s text, a list, o object
type val struct {
	kind byte
	s    string // text, or a number in Python's spelling
	a    []*val
	o    []member
}

func (v *val) get(name string) *val {
	if v == nil || v.kind != 'o' {
		return nil
	}
	for i := len(v.o) - 1; i >= 0; i-- { // the last one, as Python has it
		if v.o[i].name == name {
			return v.o[i].v
		}
	}
	return nil
}

func (v *val) text(name string) string {
	if x := v.get(name); x != nil && x.kind == 's' {
		return x.s
	}
	return ""
}

func (v *val) null() bool { return v == nil || v.kind == 'n' }

// truthy is Python's bool(v).
func (v *val) truthy() bool {
	switch {
	case v == nil:
		return false
	case v.kind == 's':
		return v.s != ""
	case v.kind == 'i' || v.kind == 'd':
		f, _ := strconv.ParseFloat(v.s, 64)
		return f != 0
	case v.kind == 'a':
		return len(v.a) > 0
	case v.kind == 'o':
		return len(v.o) > 0
	}
	return v.kind == 't'
}

var errJSON = errors.New("not valid JSON")

type reader struct {
	b       []byte
	i       int
	lenient bool
}

const maxDepth = 200

func parse(b []byte, lenient bool) (*val, error) {
	if !lenient && !utf8.Valid(b) {
		return nil, errJSON
	}
	r := &reader{b: b, lenient: lenient}
	v, e := r.value(0)
	if e != nil {
		return nil, e
	}
	r.space()
	if r.i != len(b) {
		return nil, errJSON
	}
	return v, nil
}

func (r *reader) space() {
	for r.i < len(r.b) && (r.b[r.i] == ' ' || r.b[r.i] == '\t' || r.b[r.i] == '\n' || r.b[r.i] == '\r') {
		r.i++
	}
}

func (r *reader) word(w string, k byte) (*val, error) {
	if strings.HasPrefix(string(r.b[r.i:min(len(r.b), r.i+len(w))]), w) {
		r.i += len(w)
		return &val{kind: k}, nil
	}
	return nil, errJSON
}

func (r *reader) value(depth int) (*val, error) {
	r.space()
	if r.i >= len(r.b) || depth > maxDepth {
		return nil, errJSON
	}
	switch c := r.b[r.i]; {
	case c == 'n':
		return r.word("null", 'n')
	case c == 't':
		return r.word("true", 't')
	case c == 'f':
		return r.word("false", 'f')
	case c == '"':
		s, e := r.str()
		return &val{kind: 's', s: s}, e
	case c == '-' || c >= '0' && c <= '9':
		return r.number()
	case c == '[':
		v := &val{kind: 'a'}
		r.i++
		if r.space(); r.i < len(r.b) && r.b[r.i] == ']' {
			r.i++
			return v, nil
		}
		for {
			x, e := r.value(depth + 1)
			if e != nil {
				return nil, e
			}
			v.a = append(v.a, x)
			if done, e := r.next(']'); e != nil || done {
				return v, e
			}
		}
	case c == '{':
		v := &val{kind: 'o'}
		r.i++
		if r.space(); r.i < len(r.b) && r.b[r.i] == '}' {
			r.i++
			return v, nil
		}
		var seen map[string]bool
		for {
			if r.space(); r.i >= len(r.b) || r.b[r.i] != '"' {
				return nil, errJSON
			}
			name, e := r.str()
			if e != nil {
				return nil, e
			}
			if !r.lenient {
				if len(v.o) < 16 {
					for _, m := range v.o {
						if m.name == name {
							return nil, errors.New("two members have the same name")
						}
					}
				} else {
					if seen == nil {
						seen = map[string]bool{}
						for _, m := range v.o {
							seen[m.name] = true
						}
					}
					if seen[name] {
						return nil, errors.New("two members have the same name")
					}
					seen[name] = true
				}
			}
			if r.space(); r.i >= len(r.b) || r.b[r.i] != ':' {
				return nil, errJSON
			}
			r.i++
			x, e := r.value(depth + 1)
			if e != nil {
				return nil, e
			}
			v.o = append(v.o, member{name, x})
			if done, e := r.next('}'); e != nil || done {
				return v, e
			}
		}
	}
	return nil, errJSON
}

func (r *reader) next(end byte) (bool, error) {
	r.space()
	if r.i >= len(r.b) {
		return false, errJSON
	}
	c := r.b[r.i]
	r.i++
	if c == end {
		return true, nil
	}
	if c != ',' {
		return false, errJSON
	}
	return false, nil
}

func (r *reader) str() (string, error) {
	r.i++
	start := r.i
	for r.i < len(r.b) && r.b[r.i] != '"' && r.b[r.i] != '\\' && r.b[r.i] >= 0x20 {
		r.i++
	}
	if r.i < len(r.b) && r.b[r.i] == '"' {
		s := string(r.b[start:r.i])
		r.i++
		if r.lenient {
			s = strings.ToValidUTF8(s, "\uFFFD")
		}
		return s, nil
	}
	out := append([]byte(nil), r.b[start:r.i]...)
	for r.i < len(r.b) {
		c := r.b[r.i]
		r.i++
		switch {
		case c == '"':
			if r.lenient {
				return strings.ToValidUTF8(string(out), "\uFFFD"), nil
			}
			return string(out), nil
		case c < 0x20:
			return "", errJSON
		case c != '\\':
			out = append(out, c)
		default:
			if r.i >= len(r.b) {
				return "", errJSON
			}
			c = r.b[r.i]
			r.i++
			switch c {
			case '"', '\\', '/':
				out = append(out, c)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				u, ok := r.hex4()
				if !ok {
					return "", errJSON
				}
				if utf16.IsSurrogate(u) {
					full := utf8.RuneError
					if u < 0xDC00 && r.i+6 <= len(r.b) && r.b[r.i] == '\\' && r.b[r.i+1] == 'u' {
						at := r.i
						r.i += 2
						if lo, ok := r.hex4(); ok && lo >= 0xDC00 && lo < 0xE000 {
							full = utf16.DecodeRune(u, lo)
						} else {
							r.i = at
						}
					}
					if full == utf8.RuneError && !r.lenient {
						return "", errors.New("half a character")
					}
					u = full
				}
				out = utf8.AppendRune(out, u)
			default:
				return "", errJSON
			}
		}
	}
	return "", errJSON
}

func (r *reader) hex4() (rune, bool) {
	if r.i+4 > len(r.b) {
		return 0, false
	}
	var u rune
	for _, c := range r.b[r.i : r.i+4] {
		switch {
		case c >= '0' && c <= '9':
			u = u<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			u = u<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			u = u<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	r.i += 4
	return u, true
}

func (r *reader) digits() int {
	n := r.i
	for r.i < len(r.b) && r.b[r.i] >= '0' && r.b[r.i] <= '9' {
		r.i++
	}
	return r.i - n
}

func (r *reader) number() (*val, error) {
	start := r.i
	if r.b[r.i] == '-' {
		r.i++
	}
	lead := r.i
	n := r.digits()
	if n == 0 || n > 1 && r.b[lead] == '0' || n > 1000 {
		return nil, errJSON
	}
	kind := byte('i')
	if r.i < len(r.b) && r.b[r.i] == '.' {
		r.i++
		if kind = 'd'; r.digits() == 0 {
			return nil, errJSON
		}
	}
	if r.i < len(r.b) && (r.b[r.i] == 'e' || r.b[r.i] == 'E') {
		r.i++
		if r.i < len(r.b) && (r.b[r.i] == '+' || r.b[r.i] == '-') {
			r.i++
		}
		if kind = 'd'; r.digits() == 0 {
			return nil, errJSON
		}
	}
	s := string(r.b[start:r.i])
	if kind == 'i' {
		if s == "-0" {
			s = "0"
		}
		return &val{kind: 'i', s: s}, nil
	}
	f, e := strconv.ParseFloat(s, 64)
	if e != nil || math.IsInf(f, 0) {
		if !r.lenient {
			return nil, errors.New("a number is too large")
		}
		return &val{kind: 'd', s: "0.0"}, nil
	}
	return &val{kind: 'd', s: pyFloat(f)}, nil
}

// pyFloat is repr() of a Python float.
func pyFloat(f float64) string {
	s := strconv.FormatFloat(f, 'e', -1, 64)
	i := strings.IndexByte(s, 'e')
	exp, _ := strconv.Atoi(s[i+1:])
	if exp >= -4 && exp < 16 {
		if s = strconv.FormatFloat(f, 'f', -1, 64); !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	}
	sign := "+"
	if exp < 0 {
		sign, exp = "-", -exp
	}
	d := strconv.Itoa(exp)
	if len(d) < 2 {
		d = "0" + d
	}
	return s[:i] + "e" + sign + d
}

const hexd = "0123456789abcdef"

// quote is json.dumps of text. With ascii set it is ensure_ascii=True.
func quote(b []byte, s string, ascii bool) []byte {
	b = append(b, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			i++
			switch {
			case c == '"' || c == '\\':
				b = append(b, '\\', c)
			case c == '\n':
				b = append(b, '\\', 'n')
			case c == '\r':
				b = append(b, '\\', 'r')
			case c == '\t':
				b = append(b, '\\', 't')
			case c == '\b':
				b = append(b, '\\', 'b')
			case c == '\f':
				b = append(b, '\\', 'f')
			case c < 0x20:
				b = append(b, '\\', 'u', '0', '0', hexd[c>>4], hexd[c&15])
			case c == 0x7f && ascii:
				b = append(b, c)
			default:
				b = append(b, c)
			}
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if !ascii {
			b = append(b, s[i:i+n]...)
		} else {
			us := []rune{r}
			if r > 0xFFFF {
				hi, lo := utf16.EncodeRune(r)
				us = []rune{hi, lo}
			}
			for _, u := range us {
				b = append(b, '\\', 'u', hexd[u>>12&15], hexd[u>>8&15], hexd[u>>4&15], hexd[u&15])
			}
		}
		i += n
	}
	return append(b, '"')
}

// write is json.dumps(v, separators=(",", ":"), ensure_ascii=False).
func write(b []byte, v *val, sorted bool) []byte {
	if v == nil {
		return append(b, "null"...)
	}
	switch v.kind {
	case 'n':
		return append(b, "null"...)
	case 't':
		return append(b, "true"...)
	case 'f':
		return append(b, "false"...)
	case 'i', 'd':
		return append(b, v.s...)
	case 's':
		return quote(b, v.s, false)
	case 'a':
		b = append(b, '[')
		for i, x := range v.a {
			if i > 0 {
				b = append(b, ',')
			}
			b = write(b, x, sorted)
		}
		return append(b, ']')
	}
	ms := v.o
	if sorted && len(ms) > 1 {
		ms = append([]member(nil), ms...)
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].name < ms[j].name })
	}
	b = append(b, '{')
	for i, m := range ms {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(quote(b, m.name, false), ':')
		b = write(b, m.v, sorted)
	}
	return append(b, '}')
}

func text(s string) *val { return &val{kind: 's', s: s} }
func num(n int64) *val   { return &val{kind: 'i', s: strconv.FormatInt(n, 10)} }
func obj(kv ...any) *val {
	v := &val{kind: 'o'}
	for i := 0; i < len(kv); i += 2 {
		v.o = append(v.o, member{kv[i].(string), kv[i+1].(*val)})
	}
	return v
}

// whole reads a Python int that fits. ok is false for anything else, a bool too.
func (v *val) whole() (n int64, ok bool) {
	if v == nil || v.kind != 'i' {
		return 0, false
	}
	n, e := strconv.ParseInt(v.s, 10, 64)
	return n, e == nil
}
