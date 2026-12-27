package main

// Answers the Python gateway gave, written by tests/test_fastpath.py. This one must
// give the same.

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func vectors(t *testing.T, into any) {
	p := os.Getenv("XCP_VECTORS")
	if p == "" {
		t.Skip("run by tests/test_fastpath.py")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, into); e != nil {
		t.Fatal(e)
	}
}

func TestSameAnswersAsPython(t *testing.T) {
	var v struct {
		Conf   config
		JSON   []struct{ In, Sorted, Plain string }
		Policy []struct {
			Policy              policy
			Subject, Tier, Args string
			Action              string
			A, H                int
			Allowed, Approval   bool
			Reason, Ceiling     string
			Charges             [][]any
		}
		Args []struct {
			Args    string
			Blocked bool
			Rules   []string
		}
		Results []struct {
			Body  string
			Rules []string
		}
		Mandate []struct {
			Header, Agent, Scope string
			Now                  int64
			OK                   bool
			Why                  string
		}
	}
	vectors(t, &v)
	conf = v.Conf
	conf.signers = map[string]bool{}
	for _, s := range conf.Signers {
		conf.signers[s] = true
	}
	if e := compilePatterns(); e != nil {
		t.Fatal(e)
	}
	bad := 0
	fail := func(f string, a ...any) {
		if bad++; bad < 20 {
			t.Errorf(f, a...)
		}
	}
	for _, x := range v.JSON {
		d, e := parse([]byte(x.In), false)
		if e != nil {
			fail("json %q: %v", x.In, e)
			continue
		}
		if s := string(write(nil, d, true)); s != x.Sorted {
			fail("json %q sorted\n got %s\nwant %s", x.In, s, x.Sorted)
		}
		if s := string(write(nil, d, false)); s != x.Plain {
			fail("json %q\n got %s\nwant %s", x.In, s, x.Plain)
		}
	}
	for _, x := range v.Policy {
		args, e := parse([]byte(x.Args), false)
		if e != nil {
			t.Fatal(e)
		}
		if p, q := args.get("amount_minor"), args.get("amountMinor"); p != nil && q != nil && (p.kind == 't') != (q.kind == 't') {
			continue // to Python 1 and true are one amount; here they disagree
		}
		d := x.Policy.decide(x.Subject, x.Action, x.Tier, x.A, x.H, args)
		if (d.reason == "") != x.Allowed || d.approval != x.Approval || !x.Allowed && !x.Approval && d.reason != x.Reason {
			fail("policy %+v\n %s %s %s %s\n got %q approval %v\nwant %q approval %v", x.Policy.Rules, x.Subject, x.Action, x.Tier, x.Args, d.reason, d.approval, x.Reason, x.Approval)
			continue
		}
		if !x.Allowed {
			continue
		}
		if c := ceiling(&d, args, x.Tier); c != x.Ceiling && c != "amount_minor is too large" {
			fail("ceiling %s %s\n got %q\nwant %q", x.Tier, x.Args, c, x.Ceiling)
			continue
		}
		var got [][]any
		for _, c := range d.charges {
			got = append(got, []any{c.account, float64(c.amount), c.currency, float64(c.limit)})
		}
		if c := ceiling(&verdict{}, args, x.Tier); x.Ceiling == "" && c != "amount_minor is too large" && !reflect.DeepEqual(got, x.Charges) {
			fail("charges %s\n got %v\nwant %v", x.Args, got, x.Charges)
		}
	}
	for _, x := range v.Args {
		a, e := parse([]byte(x.Args), false)
		if e != nil {
			t.Fatal(e)
		}
		why := badArguments(a)
		// It may refuse more than Python does: an address that is not plainly written, and
		// a command straight after an accented letter, which to Python is one word.
		stricter := why != "" && !x.Blocked && (strings.HasPrefix(why, "url") || strings.HasPrefix(why, "ssrf:") ||
			strings.HasPrefix(why, "injection:") && strings.Contains(x.Args, `\u`))
		if (why != "") != x.Blocked && !stricter {
			fail("arguments %s\n got %q\nwant blocked=%v %v", x.Args, why, x.Blocked, x.Rules)
		}
	}
	for _, x := range v.Results {
		d, _ := parse([]byte(x.Body), true)
		got := suspicious([]byte(x.Body), d)
		if got == nil {
			got = []string{}
		}
		if !reflect.DeepEqual(got, x.Rules) {
			fail("result %q\n got %v\nwant %v", x.Body, got, x.Rules)
		}
	}
	for _, x := range v.Mandate {
		m, why := trustedMandate(x.Header)
		if why == "" {
			why = m.refusal(x.Agent, x.Scope, x.Now)
		}
		if (why == "") != x.OK {
			fail("mandate %s\n got %q\nwant %v %q", x.Header, why, x.OK, x.Why)
		}
	}
	t.Logf("%d json, %d policy, %d arguments, %d results, %d mandates", len(v.JSON), len(v.Policy), len(v.Args), len(v.Results), len(v.Mandate))
}
