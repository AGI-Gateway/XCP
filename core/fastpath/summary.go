package main

// What a finished journal file comes to, so that a restart need not read it again.
//
// A file of 256 MB is 400,000 checked, hashed records. What a restart needs from it is who
// spent what in which minute and which retry keys are taken: a hundredth of the size. When a
// chain moves on to a new file, the old one is read once more in the background and that is
// written beside it, as c000-000000123456.sum.
//
// The journal remains the truth. The digest of each summary is written into the chain, so a
// summary somebody edited is not believed, and one that is missing is only slower. Files are
// taken from the newest back, because each commits to those before it, and applied from the
// oldest on.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type slot struct { // who may still want to say how a call ended
	fp  string
	key id16
}
type spend struct {
	fp, account, currency string
	minute                int64
}

// openCall is a call whose result is not in the same file.
type openCall struct {
	id, fp  string
	keyed   bool
	key     id16
	call    id16
	at      int64
	charges []charge
	n       int // its place in the file: of two with one key, the later one has it
}
type ending struct{ id, outcome string }

type summary struct {
	first, last int64
	from, head  string // the chain before the first record and after the last
	size        int64
	spent       map[spend]int64
	keys        map[slot]keyState
	open        []*openCall
	late        []ending         // of calls in earlier files
	sums        map[int64]string // digests of the summaries of earlier files

	calls map[string]*openCall // while it is being made
	owner map[slot]string
	n     int
}

func newSummary(first int64) *summary {
	return &summary{first: first, last: first - 1, from: genesis, head: genesis,
		spent: map[spend]int64{}, keys: map[slot]keyState{}, sums: map[int64]string{},
		calls: map[string]*openCall{}, owner: map[slot]string{}}
}

// take adds one record.
func (s *summary) take(v *val) {
	switch v.text("kind") {
	case "summary":
		n, _ := v.get("first").whole()
		s.sums[n] = v.text("digest")
	case "call":
		at, _ := v.get("at").whole()
		c := &openCall{id: v.text("call"), fp: v.text("agent"), at: at / 1000, n: s.n}
		s.n++
		if k := v.text("key"); k != "" {
			c.keyed, c.key, c.call = true, unshort(k), unshort(v.text("callDigest"))
			// The newest call with a key owns it. One before it that never left gave it up,
			// and may say so only now.
			s.owner[slot{c.fp, c.key}] = c.id
			delete(s.keys, slot{c.fp, c.key})
		}
		if cs := v.get("charges"); cs != nil {
			for _, x := range cs.a {
				n, _ := x.get("amount").whole()
				c.charges = append(c.charges, charge{account: x.text("account"), currency: x.text("currency"), amount: n})
			}
		}
		s.calls[c.id] = c
	case "result":
		id, outcome := v.text("call"), v.text("outcome")
		c := s.calls[id]
		if c == nil {
			s.late = append(s.late, ending{id, outcome})
			return
		}
		delete(s.calls, id)
		if outcome == "not sent" {
			if c.keyed && s.owner[slot{c.fp, c.key}] == id {
				delete(s.owner, slot{c.fp, c.key})
			}
			return
		}
		for _, x := range c.charges {
			s.spent[spend{c.fp, x.account, x.currency, c.at / bucketSec}] += x.amount
		}
		if c.keyed && s.owner[slot{c.fp, c.key}] == id {
			st := byte('r')
			if outcome == "done" {
				st = 'd'
			}
			s.keys[slot{c.fp, c.key}] = keyState{c.call, c.at, st}
		}
	}
}

// done is called after the last record.
func (s *summary) done() {
	for _, c := range s.calls {
		// It gave up its key and another call has had it since: only its charges are open.
		c.keyed = c.keyed && s.owner[slot{c.fp, c.key}] == c.id
		if c.keyed || len(c.charges) > 0 {
			s.open = append(s.open, c)
		}
	}
	sort.Slice(s.open, func(i, j int) bool { return s.open[i].n < s.open[j].n })
	s.calls, s.owner = nil, nil
}

// readFile makes the summary of one file of records, checking every link.
func readFile(f journalFile) (*summary, []byte, error) {
	s := newSummary(f.first)
	if st, e := os.Stat(f.path); e == nil {
		s.size = st.Size()
	}
	any := false
	at, torn, e := follow([]journalFile{f}, func(v *val) {
		if !any {
			any, s.from = true, v.text("prev")
		}
		s.take(v)
	})
	if e != nil {
		return nil, nil, e
	}
	s.done()
	if any {
		s.last, s.head = at.seq, at.head
	}
	return s, torn, nil
}

// ── on disk ──

type savedCharge struct {
	Account, Currency string
	Amount            int64
}
type savedCall struct {
	ID, FP  string
	Keyed   bool
	Key     id16
	Call    id16
	At      int64
	Charges []savedCharge
}
type savedSpend struct {
	FP, Account, Currency string
	Minute, Amount        int64
}
type saved struct {
	First, Last, Size int64
	From, Head        string
	Spent             []savedSpend
	Keys              map[string][]byte // agent -> key, call, time and state of each
	Open              []savedCall
	Late              [][2]string
	Sums              map[int64]string
}

const packed = 16 + 16 + 8 + 1

func sumPath(dir, id string, first int64) string {
	return filepath.Join(dir, fmt.Sprintf("%s-%015d.sum", id, first))
}

func (s *summary) bytes() ([]byte, error) {
	o := saved{First: s.first, Last: s.last, Size: s.size, From: s.from, Head: s.head,
		Keys: map[string][]byte{}, Sums: s.sums}
	for k, n := range s.spent {
		o.Spent = append(o.Spent, savedSpend{k.fp, k.account, k.currency, k.minute, n})
	}
	for k, st := range s.keys {
		b := append(append(o.Keys[k.fp], k.key[:]...), st.call[:]...)
		o.Keys[k.fp] = append(binary.BigEndian.AppendUint64(b, uint64(st.at)), st.state)
	}
	for _, c := range s.open {
		x := savedCall{ID: c.id, FP: c.fp, Keyed: c.keyed, Key: c.key, Call: c.call, At: c.at}
		for _, y := range c.charges {
			x.Charges = append(x.Charges, savedCharge{y.account, y.currency, y.amount})
		}
		o.Open = append(o.Open, x)
	}
	for _, l := range s.late {
		o.Late = append(o.Late, [2]string{l.id, l.outcome})
	}
	var b bytes.Buffer
	e := gob.NewEncoder(&b).Encode(o)
	return b.Bytes(), e
}

func sumDigest(b []byte) string {
	h := sha256.Sum256(b)
	return "0x" + hex.EncodeToString(h[:])
}

// loadSummary reads one that the chain vouches for.
func loadSummary(path, want string) (*summary, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	if sumDigest(b) != want {
		return nil, errors.New("it is not the one the journal names")
	}
	var o saved
	if e = gob.NewDecoder(bytes.NewReader(b)).Decode(&o); e != nil {
		return nil, e
	}
	s := newSummary(o.First)
	s.calls, s.owner = nil, nil
	s.last, s.size, s.from, s.head = o.Last, o.Size, o.From, o.Head
	for _, x := range o.Spent {
		s.spent[spend{x.FP, x.Account, x.Currency, x.Minute}] = x.Amount
	}
	for fp, b := range o.Keys {
		if len(b)%packed != 0 {
			return nil, errors.New("it is damaged")
		}
		for ; len(b) > 0; b = b[packed:] {
			s.keys[slot{fp, id16(b[:16])}] = keyState{id16(b[16:32]), int64(binary.BigEndian.Uint64(b[32:40])), b[40]}
		}
	}
	for _, x := range o.Open {
		c := &openCall{id: x.ID, fp: x.FP, keyed: x.Keyed, key: x.Key, call: x.Call, at: x.At}
		for _, y := range x.Charges {
			c.charges = append(c.charges, charge{account: y.Account, currency: y.Currency, amount: y.Amount})
		}
		s.open = append(s.open, c)
	}
	for _, l := range o.Late {
		s.late = append(s.late, ending{l[0], l[1]})
	}
	if o.Sums != nil {
		s.sums = o.Sums
	}
	return s, nil
}

var oneAtATime sync.Mutex

// summarise writes down what a finished file comes to, and has the chain vouch for it.
func (c *chain) summarise(f journalFile) error {
	oneAtATime.Lock() // it takes a core for some seconds, and calls need the others
	defer oneAtATime.Unlock()
	s, torn, e := readFile(f)
	if e != nil || len(torn) > 0 {
		return fmt.Errorf("%s cannot be read back (%v)", f.path, e)
	}
	b, e := s.bytes()
	if e != nil {
		return e
	}
	p := sumPath(c.dir, c.id, f.first)
	t, e := os.OpenFile(p+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if e != nil {
		return e
	}
	_, e = t.Write(b)
	e = errors.Join(e, t.Sync(), t.Close())
	if e == nil {
		e = os.Rename(p+".new", p)
	}
	if e != nil {
		os.Remove(p + ".new")
		return e
	}
	syncDir(c.dir)
	return c.write(record("kind", "summary", "first", f.first, "digest", sumDigest(b)))
}

// keepSummaries does so for each file as it is finished. If one cannot be written, that file
// is read in full at the next start, and tried again.
func (c *chain) keepSummaries(missed []journalFile) {
	do := func(f journalFile) {
		if e := c.summarise(f); e != nil {
			fmt.Fprintln(os.Stderr, "[fast] WARNING: no summary, so the next start is slower:", e)
		}
	}
	for _, f := range missed {
		do(f)
	}
	for f := range c.finished {
		do(f)
	}
}

// ── at the start ──

// load reads back one chain of calls. It returns where the chain stands, an unfinished last
// line, and the files that still need a summary.
func load(dir, id string, since time.Time) (at point, torn []byte, missed []journalFile, e error) {
	fs := filesOf(dir, id, ".jsonl")
	have := map[int64]bool{}
	for _, f := range fs {
		have[f.first] = true
	}
	// Once a file has a summary it may be moved away.
	for _, f := range filesOf(dir, id, ".sum") {
		if !have[f.first] && len(fs) > 0 && f.first < fs[len(fs)-1].first {
			fs = append(fs, f)
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].first < fs[j].first })
	at = point{-1, genesis}
	if len(fs) == 0 {
		return
	}
	var parts []*summary
	sums := map[int64]string{}
	for i := len(fs) - 1; i >= 0; i-- {
		f, last := fs[i], i == len(fs)-1
		st, e := os.Stat(f.path)
		// Too long ago to matter, unless the file after it is empty and needs its head.
		if e == nil && !last && st.ModTime().Before(since) && parts[0].last >= parts[0].first {
			break
		}
		var s *summary
		if want := sums[f.first]; want != "" {
			if s, e = loadSummary(sumPath(dir, id, f.first), want); e != nil {
				fmt.Printf("[fast] %s: reading all of it, as its summary cannot be used: %v\n", f.path, e)
			} else if have[f.first] && st != nil && st.Size() != s.size {
				return at, nil, nil, fmt.Errorf("%s is not as long as it was: it has been altered", f.path)
			}
		}
		if s == nil && !have[f.first] {
			return at, nil, nil, fmt.Errorf("%s-%015d.jsonl is not here, and it has no summary that can be used", id, f.first)
		}
		if s == nil {
			var t []byte
			if s, t, e = readFile(f); e != nil {
				return at, nil, nil, e
			}
			if last {
				torn = t
			} else if len(t) > 0 {
				return at, nil, nil, fmt.Errorf("%s: its last line has been altered", f.path)
			} else {
				missed = append(missed, f)
			}
		}
		for k, v := range s.sums {
			if sums[k] == "" {
				sums[k] = v // the newest word on a file is the one that counts
			}
		}
		parts = append([]*summary{s}, parts...)
	}
	r := &replay{pending: map[string]*openCall{}, owner: map[slot]string{}}
	for i, s := range parts {
		empty := s.last < s.first
		if i > 0 && (s.first != at.seq+1 || !empty && s.from != at.head) {
			return at, nil, nil, fmt.Errorf("%s-%015d does not follow the file before it", id, s.first)
		}
		if i == 0 || !empty {
			at = point{s.last, s.head}
		}
		r.apply(s)
	}
	return at, torn, missed, nil
}

type replay struct { // records of one call are in one chain, so each chain has its own
	pending map[string]*openCall
	owner   map[slot]string
}

func (r *replay) apply(s *summary) {
	now := time.Now().Unix()
	for _, l := range s.late {
		c := r.pending[l.id]
		if c == nil {
			continue
		}
		delete(r.pending, l.id)
		a := agents.locked(c.fp)
		mine := c.keyed && r.owner[slot{c.fp, c.key}] == c.id
		switch l.outcome {
		case "not sent":
			a.uncharge(c.charges, c.at)
			if mine {
				a.forget(c.key)
			}
		case "done":
			if k, ok := a.keys[c.key]; ok && mine {
				k.state = 'd'
				a.keys[c.key] = k
			}
		}
		a.Unlock()
	}
	for k, n := range s.spent {
		if (k.minute+1)*bucketSec > now-day {
			a := agents.locked(k.fp)
			a.total(k.account, k.currency).by[k.minute] += n
			a.Unlock()
		}
	}
	ks := make([]slot, 0, len(s.keys))
	for k, st := range s.keys {
		if st.at > now-day {
			ks = append(ks, k)
		}
	}
	sort.Slice(ks, func(i, j int) bool { return s.keys[ks[i]].at < s.keys[ks[j]].at })
	for _, k := range ks {
		a := agents.locked(k.fp)
		a.remember(k.key, s.keys[k])
		a.Unlock()
		delete(r.owner, k)
	}
	for _, c := range s.open {
		if c.at <= now-day-bucketSec { // spending is forgotten by the minute
			continue
		}
		a := agents.locked(c.fp)
		for _, x := range c.charges {
			a.total(x.account, x.currency).by[c.at/bucketSec] += x.amount
		}
		if c.keyed {
			a.remember(c.key, keyState{c.call, c.at, 'r'})
			r.owner[slot{c.fp, c.key}] = c.id
		}
		a.Unlock()
		r.pending[c.id] = c
	}
}
