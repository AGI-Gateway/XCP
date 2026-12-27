package main

import "math/bits"

var rc = [24]uint64{0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008}

func f1600(a *[25]uint64) {
	// theta, rho, pi, chi and iota written out, two rounds a turn so that nothing is copied.
	var b [25]uint64
	for r := 0; r < 24; r += 2 {
		round(&b, a, rc[r])
		round(a, &b, rc[r+1])
	}
}

func round(o, a *[25]uint64, iota uint64) {
	c0 := a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]
	c1 := a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]
	c2 := a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]
	c3 := a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]
	c4 := a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]
	d0 := c4 ^ bits.RotateLeft64(c1, 1)
	d1 := c0 ^ bits.RotateLeft64(c2, 1)
	d2 := c1 ^ bits.RotateLeft64(c3, 1)
	d3 := c2 ^ bits.RotateLeft64(c4, 1)
	d4 := c3 ^ bits.RotateLeft64(c0, 1)
	b0 := a[0] ^ d0
	b1 := bits.RotateLeft64(a[6]^d1, 44)
	b2 := bits.RotateLeft64(a[12]^d2, 43)
	b3 := bits.RotateLeft64(a[18]^d3, 21)
	b4 := bits.RotateLeft64(a[24]^d4, 14)
	o[0] = b0 ^ (b2 &^ b1) ^ iota
	o[1] = b1 ^ (b3 &^ b2)
	o[2] = b2 ^ (b4 &^ b3)
	o[3] = b3 ^ (b0 &^ b4)
	o[4] = b4 ^ (b1 &^ b0)
	b0 = bits.RotateLeft64(a[3]^d3, 28)
	b1 = bits.RotateLeft64(a[9]^d4, 20)
	b2 = bits.RotateLeft64(a[10]^d0, 3)
	b3 = bits.RotateLeft64(a[16]^d1, 45)
	b4 = bits.RotateLeft64(a[22]^d2, 61)
	o[5] = b0 ^ (b2 &^ b1)
	o[6] = b1 ^ (b3 &^ b2)
	o[7] = b2 ^ (b4 &^ b3)
	o[8] = b3 ^ (b0 &^ b4)
	o[9] = b4 ^ (b1 &^ b0)
	b0 = bits.RotateLeft64(a[1]^d1, 1)
	b1 = bits.RotateLeft64(a[7]^d2, 6)
	b2 = bits.RotateLeft64(a[13]^d3, 25)
	b3 = bits.RotateLeft64(a[19]^d4, 8)
	b4 = bits.RotateLeft64(a[20]^d0, 18)
	o[10] = b0 ^ (b2 &^ b1)
	o[11] = b1 ^ (b3 &^ b2)
	o[12] = b2 ^ (b4 &^ b3)
	o[13] = b3 ^ (b0 &^ b4)
	o[14] = b4 ^ (b1 &^ b0)
	b0 = bits.RotateLeft64(a[4]^d4, 27)
	b1 = bits.RotateLeft64(a[5]^d0, 36)
	b2 = bits.RotateLeft64(a[11]^d1, 10)
	b3 = bits.RotateLeft64(a[17]^d2, 15)
	b4 = bits.RotateLeft64(a[23]^d3, 56)
	o[15] = b0 ^ (b2 &^ b1)
	o[16] = b1 ^ (b3 &^ b2)
	o[17] = b2 ^ (b4 &^ b3)
	o[18] = b3 ^ (b0 &^ b4)
	o[19] = b4 ^ (b1 &^ b0)
	b0 = bits.RotateLeft64(a[2]^d2, 62)
	b1 = bits.RotateLeft64(a[8]^d3, 55)
	b2 = bits.RotateLeft64(a[14]^d4, 39)
	b3 = bits.RotateLeft64(a[15]^d0, 41)
	b4 = bits.RotateLeft64(a[21]^d1, 2)
	o[20] = b0 ^ (b2 &^ b1)
	o[21] = b1 ^ (b3 &^ b2)
	o[22] = b2 ^ (b4 &^ b3)
	o[23] = b3 ^ (b0 &^ b4)
	o[24] = b4 ^ (b1 &^ b0)
}

func keccak(d []byte) (o [32]byte) {
	var s [25]uint64
	const R = 136
	ab := func(b []byte) {
		for i := 0; i < R/8; i++ {
			s[i] ^= uint64(b[i*8]) | uint64(b[i*8+1])<<8 | uint64(b[i*8+2])<<16 | uint64(b[i*8+3])<<24 | uint64(b[i*8+4])<<32 | uint64(b[i*8+5])<<40 | uint64(b[i*8+6])<<48 | uint64(b[i*8+7])<<56
		}
		f1600(&s)
	}
	for len(d) >= R {
		ab(d[:R])
		d = d[R:]
	}
	var l [R]byte
	copy(l[:], d)
	l[len(d)] ^= 1
	l[R-1] ^= 0x80
	ab(l[:])
	for i := 0; i < 32; i++ {
		o[i] = byte(s[i/8] >> (8 * (i % 8)))
	}
	return
}
