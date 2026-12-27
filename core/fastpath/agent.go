package main

// What one agent has done: budgets, retry keys, loops, rate and calls in flight.
// trust/brakes.py and trustfirewall/limits.py have the same rules and say why.
//
// It is all in memory, under the agent's own lock, because this gateway is the only one
// that decides for this agent (home.go). The journal is what makes it last.

import (
	"container/list"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	day       = 86400
	maxKey    = 200
	maxAnswer = 1 << 20
	stripes   = 256
	bucketSec = 60
)

type id16 [16]byte

type keyState struct { // no pointers, so that millions cost the collector nothing
	call  id16
	at    int64
	state byte // r running or unknown, d done
}
type keyAt struct {
	key id16
	at  int64
}

type total struct {
	account, currency string
	by                map[int64]int64 // minute -> amount
}

type agent struct {
	sync.Mutex
	fp       string
	tier     string
	ta, th   int
	buckets  map[string]*bucket // one for each tier, so changing tier refills nothing
	dead     bool               // swept away; ask for the agent again
	inflight int
	keys     map[id16]keyState
	order    []keyAt
	totals   []*total
	recent   map[id16][]int64
	failed   map[string]*failing
	seen     time.Time
}
type bucket struct {
	tokens  float64
	updated time.Time
}
type failing struct {
	n     int
	until time.Time
}

type table struct {
	s [stripes]struct {
		sync.RWMutex
		m map[string]*agent
	}
	seed    maphash.Seed
	keys    atomic.Int64
	revoked sync.Map
}

var agents = func() *table {
	t := &table{seed: maphash.MakeSeed()}
	for i := range t.s {
		t.s[i].m = map[string]*agent{}
	}
	return t
}()

func (t *table) of(fp string) *agent {
	s := &t.s[maphash.String(t.seed, fp)%stripes]
	s.RLock()
	a := s.m[fp]
	s.RUnlock()
	if a != nil {
		return a
	}
	s.Lock()
	defer s.Unlock()
	if a = s.m[fp]; a == nil {
		a = &agent{fp: fp, tier: "A0xH0", buckets: map[string]*bucket{},
			keys: map[id16]keyState{}, recent: map[id16][]int64{}, failed: map[string]*failing{}, seen: time.Now()}
		s.m[fp] = a
	}
	return a
}

// locked is the agent, locked. The caller unlocks it.
func (t *table) locked(fp string) *agent {
	for {
		a := t.of(fp)
		a.Lock()
		if !a.dead {
			a.seen = time.Now()
			return a
		}
		a.Unlock()
	}
}

func short(b []byte) (o id16) { h := keccak(b); copy(o[:], h[:]); return }

func unshort(s string) (o id16) {
	b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	copy(o[:], b)
	return
}

// setTier narrows what a caller asks for to what its certificate can justify.
func (a *agent) setTier(claimed string) {
	ta, th := 0, 0
	if len(claimed) == 5 && strings.HasPrefix(claimed, "A") && claimed[2:4] == "xH" &&
		claimed[1] >= '0' && claimed[1] <= '2' && claimed[4] >= '0' && claimed[4] <= '2' {
		ta, th = min(int(claimed[1]-'0'), conf.MaxAgent), min(int(claimed[4]-'0'), conf.MaxHuman)
	}
	a.tier, a.ta, a.th = fmt.Sprintf("A%dxH%d", ta, th), ta, th
}

// ── rate ──

// node is the ceiling for everybody together: one number, no lock.
type nodeLimit struct {
	next     atomic.Int64 // when the bucket would be full again, in ns
	inflight atomic.Int64
}

var node nodeLimit

func (n *nodeLimit) take(cost int, now int64) bool {
	if conf.GlobalRate <= 0 {
		return true
	}
	each := int64(float64(time.Minute) / float64(conf.GlobalRate) * float64(cost))
	room := int64(float64(time.Minute) / 3) // a third of a minute's worth at once
	for {
		old := n.next.Load()
		t := max(old, now)
		if t-now > room {
			return false
		}
		if n.next.CompareAndSwap(old, t+each) {
			return true
		}
	}
}

type tierLimit struct {
	Rate, Burst, Concurrency int
	Body                     int64
	MaySpend                 bool
	SpendCap                 int64
}

// rate charges a call. It returns how long to wait, or 0. Called with the lock held.
func (a *agent) rate(cost int, now time.Time) int {
	if !conf.RateLimit {
		return 0
	}
	l := conf.Tiers[a.tier]
	per := float64(l.Rate) / 60
	b := a.buckets[a.tier]
	if b == nil {
		b = &bucket{float64(l.Burst), now}
		a.buckets[a.tier] = b
	}
	b.tokens = min(float64(l.Burst), b.tokens+max(0, now.Sub(b.updated).Seconds())*per)
	b.updated = now
	if b.tokens >= float64(cost) {
		b.tokens -= float64(cost)
		return 0
	}
	return max(1, int((float64(cost)-b.tokens)/per)+1)
}

// ── budgets ──

func (a *agent) total(account, currency string) *total {
	for _, t := range a.totals {
		if t.account == account && t.currency == currency {
			return t
		}
	}
	t := &total{account, currency, map[int64]int64{}}
	a.totals = append(a.totals, t)
	return t
}

// spent is the last 24 hours, to the minute, and never less than was spent.
func (t *total) spent(now int64) (sum int64) {
	for m, n := range t.by {
		if (m+1)*bucketSec <= now-day {
			delete(t.by, m)
		} else {
			sum += n
		}
	}
	return
}

// charge reserves every amount or none.
func (a *agent) charge(cs []charge, now int64) string {
	mine := map[*total]int64{}
	for _, c := range cs {
		t := a.total(c.account, c.currency)
		spent := t.spent(now)
		if spent+mine[t]+c.amount > c.limit {
			return fmt.Sprintf("%s is %d %s in 24 hours; %d is spent and this call needs %d",
				c.label, c.limit, c.currency, spent, c.amount)
		}
		mine[t] += c.amount
	}
	for t, n := range mine {
		t.by[now/bucketSec] += n
	}
	return ""
}

func (a *agent) uncharge(cs []charge, at int64) {
	for _, c := range cs {
		t := a.total(c.account, c.currency)
		if t.by[at/bucketSec] -= c.amount; t.by[at/bucketSec] <= 0 {
			delete(t.by, at/bucketSec)
		}
	}
}

// ── retry keys ──

func (a *agent) prune(now int64) {
	i := 0
	for ; i < len(a.order) && a.order[i].at <= now-day; i++ {
		if k, ok := a.keys[a.order[i].key]; ok && k.at == a.order[i].at {
			delete(a.keys, a.order[i].key)
			agents.keys.Add(-1)
		}
	}
	if i > 0 {
		a.order = append(a.order[:0], a.order[i:]...)
	}
}

func (a *agent) remember(k id16, s keyState) {
	if _, ok := a.keys[k]; !ok {
		agents.keys.Add(1)
	}
	a.keys[k] = s
	a.order = append(a.order, keyAt{k, s.at})
}

func (a *agent) forget(k id16) {
	if _, ok := a.keys[k]; ok {
		delete(a.keys, k)
		agents.keys.Add(-1)
	}
}

// answers keeps what tools said, for retries, in a bounded amount of memory. When one
// has gone, the retry is told that the call ran. It is never run again.
type answers struct {
	sync.Mutex
	m    map[id16]*list.Element
	l    *list.List
	size int64
}
type answer struct {
	key    id16
	status int
	body   []byte
}

var kept = func() (o [64]*answers) {
	for i := range o {
		o[i] = &answers{m: map[id16]*list.Element{}, l: list.New()}
	}
	return
}()

func answerKey(fp string, k id16) id16 { return short(append([]byte(fp), k[:]...)) }

func keep(k id16, status int, body []byte) {
	if len(body) > maxAnswer {
		return
	}
	s := kept[k[0]%64]
	s.Lock()
	defer s.Unlock()
	s.m[k] = s.l.PushFront(&answer{k, status, body})
	s.size += int64(len(body)) + 200
	for s.size > conf.AnswerBytes/64 && s.l.Len() > 1 {
		e := s.l.Back()
		x := s.l.Remove(e).(*answer)
		s.size -= int64(len(x.body)) + 200
		delete(s.m, x.key)
	}
}

func recall(k id16) *answer {
	s := kept[k[0]%64]
	s.Lock()
	defer s.Unlock()
	if e := s.m[k]; e != nil {
		return e.Value.(*answer)
	}
	return nil
}

// ── loops ──

func (a *agent) looping(call id16, target string, now time.Time) (string, int) {
	if f := a.failed[target]; f != nil && f.until.After(now) {
		return fmt.Sprintf("%s has failed %d times in a row for this agent; paused", target, f.n),
			int(f.until.Sub(now).Seconds()) + 1
	}
	if conf.LoopMost == 0 {
		return "", 0
	}
	t, w := now.UnixMilli(), int64(conf.LoopWindow)*1000
	q := a.recent[call]
	for len(q) > 0 && q[0] <= t-w {
		q = q[1:]
	}
	if len(q) >= conf.LoopMost {
		return fmt.Sprintf("the same call was made %d times in %d seconds; this looks like a loop",
			conf.LoopMost, conf.LoopWindow), int((q[0]+w-t)/1000) + 1
	}
	if len(a.recent) > 10000 {
		for k, v := range a.recent {
			if v[len(v)-1] <= t-w {
				delete(a.recent, k)
			}
		}
		for k := range a.recent { // still too many: lose some, and only this check
			if len(a.recent) <= 9000 {
				break
			}
			delete(a.recent, k)
		}
	}
	a.recent[call] = append(append(make([]int64, 0, len(q)+1), q...), t)
	return "", 0
}

func (a *agent) ended(target string, failed bool, now time.Time) {
	if !failed {
		delete(a.failed, target)
		return
	}
	f := a.failed[target]
	if f == nil {
		if len(a.failed) > 1000 {
			return
		}
		f = &failing{}
		a.failed[target] = f
	}
	if f.n++; f.n >= 10 {
		f.until = now.Add(time.Minute)
	}
}

// ── after a restart ──

type replayed struct {
	fp      string
	key     string
	at      int64
	charges []charge
}

var replaying sync.Map // call id -> *replayed

// restore applies one journal record to the state. Records of one call are in one
// chain, in order; chains are read at the same time.
func restore(v *val) {
	at, _ := v.get("at").whole()
	at /= 1000
	fp := v.text("agent")
	switch v.text("kind") {
	case "revoked":
		agents.revoked.Store(fp, true)
	case "ring":
		lastRing.Store(v.text("ring"))
	case "call":
		if at <= time.Now().Unix()-day {
			return
		}
		r := &replayed{fp: fp, key: v.text("key"), at: at}
		if cs := v.get("charges"); cs != nil {
			for _, c := range cs.a {
				n, _ := c.get("amount").whole()
				r.charges = append(r.charges, charge{account: c.text("account"), currency: c.text("currency"), amount: n})
			}
		}
		a := agents.locked(fp)
		for _, c := range r.charges {
			a.total(c.account, c.currency).by[at/bucketSec] += c.amount
		}
		if r.key != "" {
			a.remember(unshort(r.key), keyState{unshort(v.text("callDigest")), at, 'r'})
		}
		a.Unlock()
		replaying.Store(v.text("call"), r)
	case "result":
		x, ok := replaying.LoadAndDelete(v.text("call"))
		if !ok {
			return
		}
		r := x.(*replayed)
		a := agents.locked(r.fp)
		defer a.Unlock()
		switch v.text("outcome") {
		case "not sent":
			a.uncharge(r.charges, r.at)
			if r.key != "" {
				a.forget(unshort(r.key))
			}
		case "done":
			if s, ok := a.keys[unshort(r.key)]; ok && r.key != "" {
				s.state = 'd'
				a.keys[unshort(r.key)] = s
			}
		}
	}
}

// sweep forgets agents that have nothing to remember.
func sweep() {
	for range time.Tick(10 * time.Minute) {
		now := time.Now()
		for i := range agents.s {
			s := &agents.s[i]
			s.Lock()
			for fp, a := range s.m {
				a.Lock()
				a.prune(now.Unix())
				busy := a.inflight > 0 || len(a.keys) > 0 || now.Sub(a.seen) < time.Hour
				for _, t := range a.totals {
					busy = busy || t.spent(now.Unix()) > 0
				}
				a.dead = !busy
				a.Unlock()
				if !busy {
					delete(s.m, fp)
				}
			}
			s.Unlock()
		}
	}
}
