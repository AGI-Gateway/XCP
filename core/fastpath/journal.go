package main

// The journal and the state are one log.
//
// A call is written and on disk before it leaves. Whoever is waiting at that moment
// shares one disk sync, so a busy gateway syncs no more often than a quiet one. Budgets,
// retry keys and revocations are read back from the same records after a restart, so
// there is no second store to disagree with it.
//
// There are several logs, one goroutine each, and an agent always writes to the same
// one. Each is a chain that telemetry.journal can verify: every record holds the hash of
// the one before. A state that would be rebuilt from an altered record is not rebuilt.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var genesis = "0x" + strings.Repeat("0", 64)

// entry is one record, cut where "prev" and "seq" go. They are known only in the log's
// own goroutine, and the pieces keep the members in the order the hash needs.
type entry struct {
	head, mid, tail []byte
	done            chan error
}

type fields []struct {
	k string
	v any // string, int64 or json
}
type raw []byte

func record(kv ...any) *entry {
	f := make(fields, 0, len(kv)/2+3)
	for i := 0; i < len(kv); i += 2 {
		switch v := kv[i+1].(type) {
		case string:
			if v == "" {
				continue
			}
		case raw:
			if len(v) == 0 {
				continue
			}
		}
		f = append(f, struct {
			k string
			v any
		}{kv[i].(string), kv[i+1]})
	}
	f = append(f, struct {
		k string
		v any
	}{"at", time.Now().UnixMilli()}, struct {
		k string
		v any
	}{"gateway", conf.Gateway})
	sort.Slice(f, func(i, j int) bool { return f[i].k < f[j].k })
	e := &entry{}
	b := make([]byte, 0, 700)
	b = append(b, '{')
	part := 0
	for _, x := range f {
		if part == 0 && x.k > "prev" {
			e.head, b, part = b, make([]byte, 0, 300), 1
		}
		if part == 1 && x.k > "seq" {
			e.mid, b, part = b, make([]byte, 0, 300), 2
		}
		b = append(quote(b, x.k, false), ':')
		switch v := x.v.(type) {
		case string:
			if len(v) > 500 && x.k != "key" { // as telemetry.journal shortens
				n := 0
				for i := range v {
					if n == 500 {
						v = v[:i] + "…" + digest([]byte(v))[:18]
						break
					}
					n++
				}
			}
			b = quote(b, v, false)
		case int64:
			b = strconv.AppendInt(b, v, 10)
		case raw:
			b = append(b, v...)
		}
		b = append(b, ',')
	}
	switch part {
	case 0:
		e.head = b
	case 1:
		e.mid = b
	case 2:
		e.tail = b
	}
	return e
}

type chain struct {
	id     string
	dir    string
	f      *os.File
	size   int64
	in     chan *entry
	seq    int64
	prev   string
	at     atomic.Value // point
	broken atomic.Bool

	first    int64            // of the file being written
	finished chan journalFile // those that want a summary
}
type point struct {
	seq  int64
	head string
}

var errJournal = errors.New("the journal cannot be written")

func link(prev string, body []byte) string {
	h := keccak(body)
	p := make([]byte, 32, 64)
	for i := 0; i < 32; i++ {
		p[i] = unhex(prev[2+2*i])<<4 | unhex(prev[3+2*i])
	}
	return digest(append(p, h[:]...))
}

func unhex(c byte) byte {
	if c >= 'a' {
		return c - 'a' + 10
	}
	return c - '0'
}

// add puts one record at the end of buf and moves the chain on.
func (c *chain) add(buf []byte, e *entry, body []byte) ([]byte, []byte) {
	body = append(append(body[:0], e.head...), `"prev":"`...)
	body = append(append(append(body, c.prev...), `",`...), e.mid...)
	body = append(append(body, `"seq":`...), strconv.FormatInt(c.seq+1, 10)...)
	if len(e.tail) > 0 {
		body = append(append(body, ','), e.tail[:len(e.tail)-1]...)
	}
	body = append(body, '}')
	c.seq++
	c.prev = link(c.prev, body)
	buf = append(append(buf, body[:len(body)-1]...), `,"hash":"`...)
	return append(append(buf, c.prev...), "\"}\n"...), body
}

func (c *chain) run() {
	var buf, body []byte
	var wait []chan error
	for e := range c.in {
		buf, wait = buf[:0], wait[:0]
		for n := 0; ; n++ {
			buf, body = c.add(buf, e, body)
			if e.done != nil {
				wait = append(wait, e.done)
			}
			if n == 4096 {
				break
			}
			select {
			case e = <-c.in:
				if e != nil {
					continue
				}
			default:
			}
			break
		}
		err := errJournal
		if !c.broken.Load() {
			if _, err = c.f.Write(buf); err == nil && len(wait) > 0 {
				err = syscall.Fdatasync(int(c.f.Fd()))
			}
			if err != nil {
				// What is on disk is no longer known, so nothing may follow it.
				c.broken.Store(true)
				fmt.Fprintln(os.Stderr, "[fast] FATAL for calls: journal", c.id, err)
				err = errJournal
			}
		}
		c.size += int64(len(buf))
		c.at.Store(point{c.seq, c.prev})
		for _, d := range wait {
			d <- err
		}
		if c.size >= conf.JournalBytes && !c.broken.Load() {
			old := journalFile{filePath(c.dir, c.id, c.first), c.first}
			if err := c.open(c.seq + 1); err != nil {
				c.broken.Store(true)
				fmt.Fprintln(os.Stderr, "[fast] FATAL for calls: journal", c.id, err)
			} else if c.finished != nil {
				select {
				case c.finished <- old:
				default: // far behind; the next start sees to it
				}
			}
		}
	}
}

func filePath(dir, id string, first int64) string {
	return filepath.Join(dir, fmt.Sprintf("%s-%015d.jsonl", id, first))
}

// syncDir makes a file's name survive a power cut too.
func syncDir(dir string) {
	if d, e := os.Open(dir); e == nil {
		d.Sync()
		d.Close()
	}
}

// open starts a new file. The chain goes on across files.
func (c *chain) open(first int64) error {
	f, e := os.OpenFile(filePath(c.dir, c.id, first), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		return e
	}
	syncDir(c.dir)
	if c.f != nil {
		c.f.Sync()
		c.f.Close()
	}
	c.f, c.size, c.first = f, 0, first
	return nil
}

// write returns once the record is on disk.
func (c *chain) write(e *entry) error {
	if c.broken.Load() {
		return errJournal
	}
	e.done = make(chan error, 1)
	c.in <- e
	return <-e.done
}

// note returns at once. A crash can lose it, and what it would have said is then
// unknown, never assumed.
func (c *chain) note(e *entry) {
	if !c.broken.Load() {
		c.in <- e
	}
}

// ── reading it back ──

type journalFile struct {
	path  string
	first int64
}

func filesOf(dir, id, kind string) (out []journalFile) {
	ps, _ := filepath.Glob(filepath.Join(dir, id+"-*"+kind))
	for _, p := range ps {
		n, e := strconv.ParseInt(strings.TrimSuffix(filepath.Base(p)[len(id)+1:], kind), 10, 64)
		if e == nil {
			out = append(out, journalFile{p, n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].first < out[j].first })
	return
}

func chainIDs(dir string) (out []string) {
	seen := map[string]bool{}
	ps, _ := filepath.Glob(filepath.Join(dir, "*-*.jsonl"))
	for _, p := range ps {
		b := filepath.Base(p)
		if id := b[:strings.IndexByte(b, '-')]; !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sortStrings(out)
	return
}

func readRecord(line []byte) (*val, string, string) {
	v, e := parse(line, false)
	if e != nil || v.kind != 'o' {
		return nil, "", ""
	}
	body, hash := &val{kind: 'o'}, ""
	for _, m := range v.o {
		if m.name == "hash" {
			hash = m.v.s
		} else {
			body.o = append(body.o, m)
		}
	}
	prev := v.text("prev")
	if !isFootprint(prev) || link(prev, write(nil, body, true)) != hash {
		return nil, "", ""
	}
	return v, prev, hash
}

// mapped is a file's contents without a copy of it in memory. Several of these files are
// read at once. free it when nothing points into it any more.
func mapped(path string) ([]byte, func(), error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Size() == 0 {
		return nil, func() {}, e
	}
	b, e := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if e != nil {
		return nil, nil, e
	}
	return b, func() { syscall.Munmap(b) }, nil
}

// follow reads files of one chain, checks every link, and hands each record to use. The
// first may be from the middle of the chain. It returns where the chain ends and any
// unfinished last line.
func follow(files []journalFile, use func(*val)) (at point, torn []byte, e error) {
	at = point{-1, genesis}
	started := false
	for i, f := range files {
		b, free, e := mapped(f.path)
		if e != nil {
			return at, nil, e
		}
		defer free()
		if len(b) == 0 && !started {
			at.seq = f.first - 1
		}
		for n := 1; len(b) > 0; n++ {
			j := bytes.IndexByte(b, '\n')
			last := j < 0
			line := b
			if !last {
				line, b = b[:j], b[j+1:]
			} else {
				b = nil
			}
			v, prev, hash := readRecord(line)
			if v == nil || last {
				if last && i == len(files)-1 {
					return at, bytes.Clone(line), nil // the write a crash cut short
				}
				if nx, _, _ := readRecord(b[:max(0, bytes.IndexByte(b, '\n'))]); nx != nil &&
					nx.text("kind") == "recovered" && nx.text("torn") == digest(line) {
					continue
				}
				return at, nil, fmt.Errorf("%s line %d has been altered", f.path, n)
			}
			seq, _ := v.get("seq").whole()
			if !started && f.first > 0 && seq == f.first {
				at = point{seq - 1, prev} // taken up in the middle
			}
			started = true
			if prev != at.head || seq != at.seq+1 {
				return at, nil, fmt.Errorf("%s line %d does not follow the record before it", f.path, n)
			}
			at = point{seq, hash}
			use(v)
		}
	}
	return at, nil, nil
}

type journal struct {
	calls []*chain
	meta  *chain
	lock  *os.File
}

func openJournal(dir string, n int, meta func(*val)) (*journal, error) {
	if e := os.MkdirAll(dir, 0o700); e != nil {
		return nil, e
	}
	l, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if e != nil {
		return nil, e
	}
	if syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errors.New("another gateway is using " + dir)
	}
	j := &journal{lock: l}
	ids := map[string]bool{"meta": true}
	for i := 0; i < n; i++ {
		ids[fmt.Sprintf("c%03d", i)] = true
	}
	for _, id := range chainIDs(dir) {
		ids[id] = true // there were more of them once, and their records still count
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	made, errs, todo := map[string]*chain{}, []error{}, map[string][]journalFile{}
	for id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fs := filesOf(dir, id, ".jsonl")
			var at point
			var torn []byte
			var missed []journalFile
			var e error
			if id == "meta" { // small, and all of it counts for good
				at, torn, e = follow(fs, meta)
			} else {
				at, torn, missed, e = load(dir, id, time.Now().Add(-25*time.Hour))
			}
			c := &chain{id: id, dir: dir, in: make(chan *entry, 8192), seq: at.seq, prev: at.head}
			if id != "meta" {
				c.finished = make(chan journalFile, 1024)
			}
			c.at.Store(at)
			if e == nil && len(fs) > 0 {
				p := fs[len(fs)-1].path
				if c.f, e = os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600); e == nil {
					st, _ := c.f.Stat()
					c.size, c.first = st.Size(), fs[len(fs)-1].first
				}
			} else if e == nil {
				e = c.open(0)
			}
			if e == nil && len(torn) > 0 {
				if _, e = c.f.Write([]byte("\n")); e == nil {
					b, _ := c.add(nil, record("kind", "recovered", "torn", digest(torn)), nil)
					_, e = c.f.Write(b)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if e != nil {
				errs = append(errs, e)
			}
			made[id], todo[id] = c, missed
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	for i := 0; i < n; i++ {
		c := made[fmt.Sprintf("c%03d", i)]
		j.calls = append(j.calls, c)
		go c.run()
		go c.keepSummaries(todo[c.id])
	}
	j.meta = made["meta"]
	go j.meta.run()
	return j, nil
}

// checkpoint is one line that commits to where every chain stands. It has the form
// telemetry.journal signs, with the heads digested into one.
func (j *journal) checkpoint() ([]byte, error) {
	list, total := &val{kind: 'a'}, int64(0)
	for _, c := range append([]*chain{j.meta}, j.calls...) {
		p := c.at.Load().(point)
		total += p.seq + 1
		list.a = append(list.a, obj("chain", text(c.id), "head", text(p.head), "seq", num(p.seq)))
	}
	c := obj("at", num(time.Now().UnixMilli()), "gateway", text(conf.Gateway),
		"head", text(digest(write(nil, list, true))), "seq", num(total))
	if conf.nodeKey != nil {
		s, e := signText(conf.nodeKey, "XCP-Journal-v1:"+digest(write(nil, c, true)))
		if e != nil {
			return nil, e
		}
		c.o = append(c.o, member{"signature", text(s)})
	}
	c.o = append(c.o, member{"chains", list})
	return write(nil, c, false), nil
}

// verifyDir is `xcp-fast verify DIR`.
func verifyDir(dir string) int {
	bad := 0
	ids := chainIDs(dir)
	if len(ids) == 0 {
		fmt.Println("no journal in", dir)
		return 1
	}
	for _, id := range ids {
		n := 0
		at, torn, e := follow(filesOf(dir, id, ".jsonl"), func(*val) { n++ })
		switch {
		case e != nil:
			fmt.Println(id, "BROKEN:", e)
			bad = 1
		case len(torn) > 0:
			fmt.Printf("%s intact, %d records, and an unfinished last line\n", id, n)
		default:
			fmt.Printf("%s intact, records %d to %d, head %s\n", id, at.seq+1-int64(n), at.seq, at.head)
		}
	}
	return bad
}
