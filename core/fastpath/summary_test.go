package main

// A restart must remember the same whether it reads summaries or every record.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

var whenWritten = regexp.MustCompile(`"at":\d+`)

func firstOf(path string) (n int64) {
	fmt.Sscan(strings.TrimLeft(strings.TrimSuffix(filepath.Base(path)[5:], ".jsonl"), "0"), &n)
	return
}

func reset() {
	agents.keys.Store(0)
	for i := range agents.s {
		agents.s[i].m = map[string]*agent{}
	}
}

// state is everything about calls that a restart has to bring back.
func state() map[string]any {
	o := map[string]any{}
	n := 0
	for i := range agents.s {
		for fp, a := range agents.s[i].m {
			for k, v := range a.keys {
				o[fmt.Sprintf("key %s %x", fp, k)] = v
				n++
			}
			for _, t := range a.totals {
				for m, x := range t.by {
					if x != 0 {
						o[fmt.Sprintf("spent %s %s %s %d", fp, t.account, t.currency, m)] = x
					}
				}
			}
		}
	}
	if int64(n) != agents.keys.Load() {
		o["the count of keys is wrong"] = agents.keys.Load()
	}
	return o
}

func fresh(t *testing.T, dir string) *chain {
	c := &chain{id: "c000", dir: dir, in: make(chan *entry, 8192), seq: -1, prev: genesis,
		finished: make(chan journalFile, 1024)}
	c.at.Store(point{-1, genesis})
	if e := c.open(0); e != nil {
		t.Fatal(e)
	}
	over := make(chan bool)
	go func() { c.run(); close(over) }()
	t.Cleanup(func() { close(c.in); <-over })
	return c
}

func TestARestartRemembersTheSameWithSummaries(t *testing.T) {
	conf = config{JournalBytes: 60_000, RateLimit: true}
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed))
	t.Log("seed", seed)
	dir := t.TempDir()
	c := fresh(t, dir)
	reset()

	type live struct {
		fp, id  string
		k       id16
		keyed   bool
		cs      []charge
		at      int64
		outcome string
	}
	var running []*live
	say := func(l *live) { // the gateway gives back first and writes it down after
		c.note(record("kind", "result", "agent", l.fp, "call", l.id, "outcome", l.outcome))
	}
	end := func(i int) *live {
		l := running[i]
		running = append(running[:i], running[i+1:]...)
		l.outcome = []string{"done", "done", "not sent", "unknown"}[r.Intn(4)]
		a := agents.locked(l.fp)
		switch l.outcome {
		case "not sent":
			a.uncharge(l.cs, l.at)
			if l.keyed {
				a.forget(l.k)
			}
		case "done":
			if s, ok := a.keys[l.k]; ok && l.keyed {
				s.state = 'd'
				a.keys[l.k] = s
			}
		}
		a.Unlock()
		return l
	}
	var unsaid []*live
	for i := 0; i < 6000; i++ {
		if len(running) > 0 && r.Intn(2) == 0 {
			l := end(r.Intn(len(running)))
			if r.Intn(3) == 0 { // and another call can get in between
				unsaid = append(unsaid, l)
			} else {
				say(l)
			}
		}
		if len(unsaid) > 0 && r.Intn(5) == 0 {
			say(unsaid[0])
			unsaid = unsaid[1:]
		}
		l := &live{fp: "0x" + strings.Repeat(fmt.Sprint(r.Intn(5)), 64), id: fmt.Sprint("c-", i), at: time.Now().Unix()}
		if r.Intn(20) == 0 {
			// Some of it is over a day old, and none just about to be.
			if ago := int64(r.Intn(2 * day)); ago < day-300 || ago > day+300 {
				l.at -= ago
			}
		}
		var rec []any
		if r.Intn(4) > 0 {
			l.keyed, l.k = true, short([]byte(fmt.Sprint(r.Intn(3000))))
			for _, u := range unsaid { // take a key just given up, before that is written
				if u.keyed && u.outcome == "not sent" && r.Intn(3) == 0 {
					l.fp, l.k = u.fp, u.k
				}
			}
			cd := short([]byte(l.id))
			a := agents.locked(l.fp)
			_, taken := a.keys[l.k]
			if !taken {
				a.remember(l.k, keyState{cd, l.at, 'r'})
			}
			a.Unlock()
			if taken {
				continue
			}
			rec = append(rec, "key", "0x"+hex.EncodeToString(l.k[:]), "callDigest", "0x"+hex.EncodeToString(cd[:]))
		}
		if r.Intn(2) == 0 {
			l.cs = []charge{{account: "a", currency: "USD", amount: int64(r.Intn(90) + 1)}, {account: "tier", currency: "USD", amount: 7}}
			v := &val{kind: 'a'}
			a := agents.locked(l.fp)
			for _, x := range l.cs {
				a.total(x.account, x.currency).by[l.at/bucketSec] += x.amount
				v.a = append(v.a, obj("account", text(x.account), "amount", num(x.amount), "currency", text(x.currency)))
			}
			a.Unlock()
			rec = append(rec, "charges", raw(write(nil, v, true)))
		}
		e := record(append(rec, "kind", "call", "agent", l.fp, "call", l.id)...)
		// record() writes the time itself; put back the one this call pretends to have.
		e.head = whenWritten.ReplaceAll(e.head, []byte(fmt.Sprintf(`"at":%d`, l.at*1000)))
		if c.write(e) != nil {
			t.Fatal("not written")
		}
		running = append(running, l)
		select {
		case f := <-c.finished:
			if r.Intn(4) > 0 { // now and then one is missing
				if e := c.summarise(f); e != nil {
					t.Fatal(e)
				}
			}
		default:
		}
	}
	for _, l := range unsaid {
		say(l)
	}
	c.write(record("kind", "stopped"))
	old := time.Now().Unix() - day
	want := state()
	for k, v := range want {
		var m int64
		if s, ok := v.(keyState); ok && s.at <= old {
			delete(want, k)
		} else if i := strings.LastIndexByte(k, ' '); strings.HasPrefix(k, "spent") {
			if fmt.Sscan(k[i:], &m); (m+1)*bucketSec <= old {
				delete(want, k)
			}
		}
	}
	delete(want, "the count of keys is wrong")
	sums, _ := filepath.Glob(filepath.Join(dir, "*.sum"))
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if len(sums) < 8 || len(files) <= len(sums) || len(want) < 1000 {
		t.Fatalf("%d summaries, %d files, %d things to remember", len(sums), len(files), len(want))
	}
	again := func(what string) (point, []journalFile) {
		t.Helper()
		reset()
		at, _, missed, e := load(dir, "c000", time.Now().Add(-25*time.Hour))
		if e != nil {
			t.Fatal(what, e)
		}
		got := state()
		if !reflect.DeepEqual(got, want) {
			n := 0
			for k, v := range want {
				if !reflect.DeepEqual(got[k], v) && n < 5 {
					n++
					t.Errorf("%s: %s: %v and not %v", what, k, got[k], v)
				}
			}
			for k, v := range got {
				if _, ok := want[k]; !ok && n < 10 {
					n++
					t.Errorf("%s: %s: %v out of nowhere", what, k, v)
				}
			}
			t.Fatal(what, "is not what it was: ", len(got), len(want))
		}
		return at, missed
	}
	at, missed := again("with summaries")
	if at != c.at.Load().(point) || len(missed) != len(files)-1-len(sums) {
		t.Fatal("stands at", at, "with", len(missed), "to do")
	}

	// A finished file with a summary may be moved away, and one that changed is noticed.
	f := strings.TrimSuffix(sums[len(sums)/2], ".sum") + ".jsonl"
	b, _ := os.ReadFile(f)
	os.Remove(f)
	if at2, _ := again("with a file moved away"); at2 != at {
		t.Fatal("ends elsewhere")
	}
	os.WriteFile(f, b[:len(b)-1], 0o600)
	if _, _, _, e := load(dir, "c000", time.Time{}); e == nil {
		t.Fatal("a shorter file was taken for the one it was")
	}
	os.WriteFile(f, b, 0o600)

	// Nor can a file be written anew, though every link in it holds.
	s, _, e := readFile(journalFile{f, firstOf(f)})
	if e != nil {
		t.Fatal(e)
	}
	forged, was, body := &chain{seq: s.first - 1, prev: s.from}, len(bytes.Split(b, []byte("\n")))-1, []byte(nil)
	var all []byte
	for i := 0; i < was; i++ {
		all, body = forged.add(all, record("kind", "refusal"), body)
	}
	sf := strings.TrimSuffix(f, ".jsonl") + ".sum"
	sb, _ := os.ReadFile(sf)
	os.Remove(sf)
	os.WriteFile(f, all, 0o600)
	if _, _, _, e := load(dir, "c000", time.Time{}); e == nil || !strings.Contains(e.Error(), "does not follow") {
		t.Fatal("history was rewritten and nobody noticed: ", e)
	}
	os.WriteFile(f, b, 0o600)
	os.WriteFile(sf, sb, 0o600)

	// A summary somebody edited is not believed. The records are.
	x := sums[len(sums)/3]
	b, _ = os.ReadFile(x)
	bad := append([]byte(nil), b...)
	bad[len(bad)/2] ^= 1
	os.WriteFile(x, bad, 0o600)
	if _, m := again("with an edited summary"); len(m) != len(missed)+1 {
		t.Fatal("an edited summary was used")
	}
	os.Remove(strings.TrimSuffix(x, ".sum") + ".jsonl")
	if _, _, _, e := load(dir, "c000", time.Time{}); e == nil {
		t.Fatal("started without records and without a summary to trust")
	}
	os.WriteFile(strings.TrimSuffix(x, ".sum")+".jsonl", nil, 0o600)
	if _, _, _, e := load(dir, "c000", time.Time{}); e == nil {
		t.Fatal("an emptied file was accepted")
	}
}

func TestARestartWithoutAnySummary(t *testing.T) {
	// The same traffic, read in full, comes to the same: the model is not the summary's own.
	conf = config{JournalBytes: 1 << 30, RateLimit: true}
	dir := t.TempDir()
	c := fresh(t, dir)
	fp := "0x" + strings.Repeat("a", 64)
	k := "0x" + strings.Repeat("b", 32)
	ch := raw(`[{"account":"a","amount":5,"currency":"USD"}]`)
	call := func(id string) {
		c.write(record("kind", "call", "agent", fp, "call", id, "key", k, "callDigest", k, "charges", ch))
	}
	call("1")
	call("2") // "1" never left and gave up the key, and says so only after "2" took it
	c.write(record("kind", "result", "agent", fp, "call", "1", "outcome", "not sent"))
	reset()
	if _, _, _, e := load(dir, "c000", time.Time{}); e != nil {
		t.Fatal(e)
	}
	a := agents.locked(fp)
	defer a.Unlock()
	if s, ok := a.keys[unshort(k)]; !ok || s.state != 'r' {
		t.Fatal("the second call's key was given up with the first one's, so it could run twice")
	}
	if n := a.total("a", "USD").spent(time.Now().Unix()); n != 5 {
		t.Fatal("spent", n)
	}
}

// The same, with the first call's result in the next file.
func TestAKeyStaysWithTheCallThatHasIt(t *testing.T) {
	fp, k := "0x"+strings.Repeat("a", 64), "0x"+strings.Repeat("b", 32)
	call := func(id string) *val {
		return obj("kind", text("call"), "at", num(time.Now().UnixMilli()), "agent", text(fp),
			"call", text(id), "key", text(k), "callDigest", text(k))
	}
	result := func(id, outcome string) *val {
		return obj("kind", text("result"), "call", text(id), "outcome", text(outcome))
	}
	one, two := newSummary(0), newSummary(3)
	for _, v := range []*val{call("1"), call("2"), result("2", "done")} {
		one.take(v)
	}
	two.take(result("1", "not sent"))
	reset()
	r := &replay{pending: map[string]*openCall{}, owner: map[slot]string{}}
	for _, s := range []*summary{one, two} {
		s.done()
		r.apply(s)
	}
	a := agents.locked(fp)
	defer a.Unlock()
	if s, ok := a.keys[unshort(k)]; !ok || s.state != 'd' {
		t.Fatal("a finished call lost its key, so a retry would run it again")
	}
}
