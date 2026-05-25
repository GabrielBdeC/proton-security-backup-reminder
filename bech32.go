package main

import (
	"errors"
	"fmt"
	"strings"
)

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Encode(hrp string, data []byte) (string, error) {
	five, err := convertBits(data, 8, 5, true)
	if err != nil {
		return "", err
	}
	hrpLower := strings.ToLower(hrp)
	combined := append(append([]byte{}, five...), bech32CreateChecksum(hrpLower, five)...)
	var b strings.Builder
	b.WriteString(hrpLower)
	b.WriteByte('1')
	for _, p := range combined {
		if int(p) >= len(bech32Charset) {
			return "", errors.New("bech32: invalid data")
		}
		b.WriteByte(bech32Charset[p])
	}
	return b.String(), nil
}

func bech32Decode(s string) (string, []byte, error) {
	if s == "" {
		return "", nil, errors.New("bech32: empty string")
	}
	mixed := strings.ToLower(s) != s && strings.ToUpper(s) != s
	if mixed {
		return "", nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos <= 0 || pos+7 > len(s) {
		return "", nil, errors.New("bech32: invalid separator")
	}
	hrp := s[:pos]
	dataPart := s[pos+1:]
	data := make([]byte, len(dataPart))
	for i := range dataPart {
		idx := strings.IndexByte(bech32Charset, dataPart[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("bech32: invalid character %q", dataPart[i])
		}
		data[i] = byte(idx)
	}
	if !bech32VerifyChecksum(hrp, data) {
		return "", nil, errors.New("bech32: invalid checksum")
	}
	payload, err := convertBits(data[:len(data)-6], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, payload, nil
}

func bech32HrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if ((top >> uint(i)) & 1) == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32CreateChecksum(hrp string, data []byte) []byte {
	values := append(bech32HrpExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ 1
	ret := make([]byte, 6)
	for i := 0; i < 6; i++ {
		ret[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return ret
}

func bech32VerifyChecksum(hrp string, data []byte) bool {
	values := append(bech32HrpExpand(hrp), data...)
	return bech32Polymod(values) == 1
}

func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var acc uint
	var bits uint
	maxv := uint((1 << to) - 1)
	maxAcc := uint((1 << (from + to - 1)) - 1)
	ret := make([]byte, 0, len(data)*int(from)/int(to))
	for _, value := range data {
		v := uint(value)
		if v>>from != 0 {
			return nil, errors.New("bech32: invalid data range")
		}
		acc = ((acc << from) | v) & maxAcc
		bits += from
		for bits >= to {
			bits -= to
			ret = append(ret, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(to-bits))&maxv))
		}
	} else if bits >= from || ((acc<<(to-bits))&maxv) != 0 {
		return nil, errors.New("bech32: invalid padding")
	}
	return ret, nil
}
