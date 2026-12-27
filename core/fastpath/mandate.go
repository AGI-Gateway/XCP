package main

// protocol/mandate.py: who signed what, for whom, until when.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const maxLifetime = 90 * 86400

var isFootprint = regexp.MustCompile(`^0x[0-9a-f]{64}$`).MatchString

func digest(parts ...[]byte) string {
	d := parts[0]
	if len(parts) > 1 {
		d = bytes.Join(parts, nil)
	}
	h := keccak(d)
	return "0x" + hex.EncodeToString(h[:])
}

func ks(s string) []byte { h := keccak([]byte(s)); return h[:] }

func word(v uint64) []byte {
	o := make([]byte, 32)
	for i := 0; i < 8; i++ {
		o[31-i] = byte(v >> (8 * i))
	}
	return o
}

type mandate struct {
	id, delegator, agent string
	scopes               []string
	notAfter             int64
	signature            string
}

// readMandate returns why it is not one, or "".
func readMandate(header string) (*mandate, string) {
	if header == "" {
		return nil, "no mandate proof"
	}
	v, e := parse([]byte(header), false)
	if e != nil || v.kind != 'o' {
		return nil, "malformed mandate proof"
	}
	m := &mandate{id: v.text("mandateId"), delegator: v.text("delegator"),
		agent: v.text("agent"), signature: v.text("signature")}
	if m.id == "" || m.delegator == "" {
		return nil, "mandate needs a mandateId and a delegator"
	}
	if !isFootprint(m.agent) {
		return nil, "mandate does not name the agent it was given to"
	}
	s := v.get("mandateScope")
	if s == nil || s.kind != 'a' || len(s.a) == 0 || len(s.a) > 256 {
		return nil, "mandateScope must be a non-empty list of scopes"
	}
	for _, x := range s.a {
		if x.kind != 's' || x.s == "" {
			return nil, "mandateScope must be a non-empty list of scopes"
		}
		m.scopes = append(m.scopes, x.s)
	}
	n, ok := v.get("notAfter").whole()
	if !ok || n <= 0 {
		return nil, "mandate has no usable expiry"
	}
	m.notAfter = n
	return m, ""
}

// signedBytes is what its delegator signed (EIP-712).
func (m *mandate) signedBytes(chain uint64) []byte {
	sc := []byte{'['}
	for i, s := range m.scopes {
		if i > 0 {
			sc = append(sc, ", "...)
		}
		sc = quote(sc, s, true)
	}
	sc = append(sc, ']')
	domain := keccak(bytes.Join([][]byte{
		ks("EIP712Domain(string name,string version,uint256 chainId)"),
		ks("ERC8004x"), ks("2"), word(chain)}, nil))
	body := keccak(bytes.Join([][]byte{
		ks("Mandate(string mandateId,string delegator,string agent,string scope,uint64 notAfter)"),
		ks(m.id), ks(m.delegator), ks(m.agent), ks(string(sc)), word(uint64(m.notAfter))}, nil))
	return bytes.Join([][]byte{{0x19, 1}, domain[:], body[:]}, nil)
}

func address(pub *secp256k1.PublicKey) string {
	h := keccak(pub.SerializeUncompressed()[1:])
	return "0x" + hex.EncodeToString(h[12:])
}

func recoverAddress(hash []byte, signature string) string {
	sig, e := hex.DecodeString(strings.TrimPrefix(signature, "0x"))
	if e != nil {
		return ""
	}
	return recoverBytes(hash, sig)
}

func recoverBytes(hash, sig []byte) string {
	if len(sig) != 65 {
		return ""
	}
	v := sig[64]
	if v < 2 {
		v += 27
	}
	if v != 27 && v != 28 {
		return ""
	}
	pub, _, e := ecdsa.RecoverCompact(append([]byte{v}, sig[:64]...), hash)
	if e != nil {
		return ""
	}
	return address(pub)
}

// ── hybrid signatures: protocol/signing.py ──

const (
	hybridPrefix = "mldsa65:"
	hybridMark   = "+mldsa65:"
	pqPublic     = 1952
	pqSignature  = 3309
)

var pqOptions = &mldsa.Options{Context: "XCP"}

// signerOf is who signed these bytes, or "". A hybrid is one name for both of its keys, so
// a signature with one half missing is somebody else's.
func signerOf(signed []byte, signature string) string {
	h := keccak(signed)
	text, hybrid := strings.CutPrefix(signature, hybridPrefix)
	if !hybrid {
		return recoverAddress(h[:], signature)
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(text)
	if e != nil || len(b) != 65+pqPublic+pqSignature || strings.ContainsAny(text, "\r\n") {
		return ""
	}
	raw := b[65 : 65+pqPublic]
	pub, e := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if e != nil || mldsa.Verify(pub, signed, b[65+pqPublic:], pqOptions) != nil {
		return ""
	}
	who := recoverBytes(h[:], b[:65])
	if who == "" {
		return ""
	}
	return who + hybridMark + digest(raw)
}

// signingKey is XCP_NODE_KEY: classical, or hybrid.
type signingKey struct {
	classical *secp256k1.PrivateKey
	pq        *mldsa.PrivateKey
}

func readKey(s string) (*signingKey, error) {
	bad := errors.New("XCP_NODE_KEY is not a private key")
	c, seed, hybrid := strings.Cut(s, hybridMark)
	b, e := hex.DecodeString(strings.TrimPrefix(c, "0x"))
	if e != nil || len(b) != 32 {
		return nil, bad
	}
	k := &signingKey{classical: secp256k1.PrivKeyFromBytes(b)}
	if hybrid {
		if b, e = hex.DecodeString(strings.TrimPrefix(seed, "0x")); e != nil || len(b) != 32 {
			return nil, bad
		}
		if k.pq, e = mldsa.NewPrivateKey(mldsa.MLDSA65(), b); e != nil {
			return nil, e
		}
	}
	return k, nil
}

// signText is protocol.signing.sign of eth_account's encode_defunct(text=...).
func signText(key *signingKey, s string) (string, error) {
	signed := []byte("\x19Ethereum Signed Message:\n" + strconv.Itoa(len(s)) + s)
	h := keccak(signed)
	c := ecdsa.SignCompact(key.classical, h[:], false)
	sig := append(c[1:65:65], c[0])
	if key.pq == nil {
		return "0x" + hex.EncodeToString(sig), nil
	}
	p, e := key.pq.Sign(nil, signed, pqOptions)
	if e != nil {
		return "", e
	}
	sig = append(append(sig, key.pq.PublicKey().Bytes()...), p...)
	return hybridPrefix + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ── signatures seen lately ──
// Recovering a signature costs more than all other checks together, and an agent
// shows the same mandate with every call. Only "this content was signed by a trusted
// person" is remembered. Expiry, agent and scope are judged every time.
type mandates struct {
	sync.RWMutex
	m map[[32]byte]*mandate
}

const maxMandates = 100_000

var signed = mandates{m: map[[32]byte]*mandate{}}

func trustedMandate(header string) (*mandate, string) {
	k := sha256.Sum256([]byte(header))
	signed.RLock()
	m := signed.m[k]
	signed.RUnlock()
	if m != nil {
		return m, ""
	}
	m, why := readMandate(header)
	if why != "" {
		return nil, why
	}
	who := signerOf(m.signedBytes(conf.ChainID), m.signature)
	switch {
	case m.signature == "":
		return nil, "mandate is not signed"
	case who == "":
		return nil, "mandate signature is invalid"
	case who != strings.ToLower(m.delegator):
		return nil, "mandate was not signed by its delegator"
	case !conf.signers[who]:
		return nil, "mandate was signed by someone this node does not trust"
	}
	signed.Lock()
	if len(signed.m) >= maxMandates {
		for old := range signed.m { // any one: it is only checked again
			delete(signed.m, old)
			break
		}
	}
	signed.m[k] = m
	signed.Unlock()
	return m, ""
}

func covers(granted, asked string) bool {
	if strings.HasSuffix(granted, "*") {
		return strings.HasPrefix(asked, granted[:len(granted)-1])
	}
	return granted == asked
}

func (m *mandate) refusal(agent, scope string, now int64) string {
	switch {
	case m.notAfter <= now:
		return "mandate expired"
	case m.notAfter > now+maxLifetime:
		return "mandate lasts longer than 90 days"
	case m.agent != agent:
		return "mandate was given to another agent"
	}
	for _, g := range m.scopes {
		if covers(g, scope) {
			return ""
		}
	}
	return "scope " + scope + " not granted"
}
