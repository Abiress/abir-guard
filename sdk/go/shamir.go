package abirguard

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const shamirPrime = 251

// ShamirShare represents a single (t, n) threshold share over GF(251).
type ShamirShare struct {
	Index uint8  `json:"index"`
	Data  []byte `json:"data"`
}

func sampleGF251(nonzero bool) (uint8, error) {
	var min uint8
	if nonzero {
		min = 1
	}
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if b[0] >= min && b[0] < shamirPrime {
			return b[0], nil
		}
	}
}

func gf251Inv(a uint8) (uint8, error) {
	if a == 0 {
		return 0, errors.New("cannot invert zero in GF(251)")
	}
	var result uint16 = 1
	base := uint16(a)
	exp := uint16(shamirPrime - 2)
	for exp > 0 {
		if exp&1 == 1 {
			result = (result * base) % shamirPrime
		}
		base = (base * base) % shamirPrime
		exp >>= 1
	}
	return uint8(result), nil
}

// ShamirSplit splits arbitrary binary secrets (0..255 bytes) into numShares threshold shares
// over GF(251) using fixed two-digit base-251 pairs matching src/shamir.rs.
func ShamirSplit(secret []byte, threshold, numShares int) ([]ShamirShare, error) {
	if len(secret) == 0 {
		return nil, errors.New("secret cannot be empty")
	}
	if threshold < 2 {
		return nil, errors.New("threshold must be >= 2")
	}
	if numShares < threshold {
		return nil, errors.New("numShares must be >= threshold")
	}
	if numShares > 250 {
		return nil, errors.New("numShares must be <= 250 in GF(251)")
	}

	encodedLen := len(secret) * 2
	shares := make([]ShamirShare, numShares)
	for i := 0; i < numShares; i++ {
		shares[i] = ShamirShare{
			Index: uint8(i + 1),
			Data:  make([]byte, encodedLen),
		}
	}

	coeffs := make([]uint8, threshold)
	defer clear(coeffs)
	for byteIdx, b := range secret {
		digits := [2]uint8{b / shamirPrime, b % shamirPrime}
		for subIdx, digit := range digits {
			elemIdx := byteIdx*2 + subIdx
			coeffs[0] = digit
			for c := 1; c < threshold-1; c++ {
				v, err := sampleGF251(false)
				if err != nil {
					return nil, err
				}
				coeffs[c] = v
			}
			hi, err := sampleGF251(true)
			if err != nil {
				return nil, err
			}
			coeffs[threshold-1] = hi

			for sIdx := range shares {
				x := uint16(shares[sIdx].Index)
				var y uint16
				var xPow uint16 = 1
				for _, coef := range coeffs {
					y = (y + uint16(coef)*xPow) % shamirPrime
					xPow = (xPow * x) % shamirPrime
				}
				shares[sIdx].Data[elemIdx] = uint8(y)
			}
		}
	}

	return shares, nil
}

// ShamirReconstruct reconstructs an arbitrary binary secret from at least t GF(251) shares.
func ShamirReconstruct(shares []ShamirShare) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("need at least two shares")
	}
	encodedLen := len(shares[0].Data)
	if encodedLen == 0 || encodedLen%2 != 0 {
		return nil, fmt.Errorf("invalid encoded share length %d (must be positive and even)", encodedLen)
	}
	seen := make(map[uint8]struct{}, len(shares))
	for _, s := range shares {
		if s.Index < 1 || s.Index >= shamirPrime {
			return nil, fmt.Errorf("invalid share index %d (must be 1..250)", s.Index)
		}
		if _, exists := seen[s.Index]; exists {
			return nil, fmt.Errorf("duplicate share index %d", s.Index)
		}
		seen[s.Index] = struct{}{}
		if len(s.Data) != encodedLen {
			return nil, fmt.Errorf("mismatched share length %d vs %d", len(s.Data), encodedLen)
		}
		for _, elem := range s.Data {
			if elem >= shamirPrime {
				return nil, fmt.Errorf("invalid GF(251) share element %d", elem)
			}
		}
	}

	elements := make([]uint8, encodedLen)
	defer clear(elements)
	for elemIdx := 0; elemIdx < encodedLen; elemIdx++ {
		var result uint16
		for i, si := range shares {
			xi := uint16(si.Index)
			yi := uint16(si.Data[elemIdx])
			var num uint16 = 1
			var den uint16 = 1
			for j, sj := range shares {
				if i == j {
					continue
				}
				xj := uint16(sj.Index)
				num = (num * ((shamirPrime - xj) % shamirPrime)) % shamirPrime
				den = (den * ((xi + shamirPrime - xj) % shamirPrime)) % shamirPrime
			}
			inv, err := gf251Inv(uint8(den))
			if err != nil {
				return nil, err
			}
			lagrange := (num * uint16(inv)) % shamirPrime
			result = (result + lagrange*yi) % shamirPrime
		}
		elements[elemIdx] = uint8(result)
	}

	out := make([]byte, encodedLen/2)
	for i := 0; i < len(out); i++ {
		val := uint16(elements[i*2])*shamirPrime + uint16(elements[i*2+1])
		if val > 255 {
			return nil, fmt.Errorf("decoded byte %d exceeds 255", val)
		}
		out[i] = uint8(val)
	}
	return out, nil
}

// EncodeShamirShares encodes shares into "index:base64" strings matching Rust encode_shares.
func EncodeShamirShares(shares []ShamirShare) []string {
	out := make([]string, len(shares))
	for i, s := range shares {
		out[i] = fmt.Sprintf("%d:%s", s.Index, base64.StdEncoding.EncodeToString(s.Data))
	}
	return out
}

// DecodeShamirShares parses "index:base64" share strings.
func DecodeShamirShares(encoded []string) ([]ShamirShare, error) {
	out := make([]ShamirShare, len(encoded))
	for i, entry := range encoded {
		idxStr, b64, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("invalid encoded share %q", entry)
		}
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 1 || idx >= shamirPrime {
			return nil, fmt.Errorf("invalid share index %q", idxStr)
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, err
		}
		out[i] = ShamirShare{Index: uint8(idx), Data: raw}
	}
	return out, nil
}
