package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// ErrShort reports truncated wire data.
var ErrShort = errors.New("dns: message too short")

type fieldKind int

const (
	kName fieldKind = iota
	kU8
	kU16
	kU32
	kU48
	kA
	kAAAA
	kTXT
	kCS
	kRest
	kHex
	kHex8
	kB32Hex8
	kB64
	kB64Len16
	kBitmap
	kTime
	kType
	kSvc
	kOpt
)

type field struct {
	index    int
	kind     fieldKind
	compress bool
	canon    bool
}

var kindByTag = map[string]fieldKind{
	"name": kName, "u8": kU8, "u16": kU16, "u32": kU32, "u48": kU48, "a": kA, "aaaa": kAAAA,
	"txt": kTXT, "cs": kCS, "rest": kRest, "hex": kHex, "hex8": kHex8, "b32hex8": kB32Hex8,
	"b64": kB64, "b64len16": kB64Len16, "bitmap": kBitmap, "time": kTime, "type": kType,
	"svc": kSvc, "opt": kOpt,
}

var plans sync.Map // reflect.Type -> []field

func planOf(t reflect.Type) []field {
	if p, ok := plans.Load(t); ok {
		return p.([]field)
	}
	var fs []field
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("dns")
		if tag == "" {
			continue
		}
		parts := strings.Split(tag, ",")
		k, ok := kindByTag[parts[0]]
		if !ok {
			panic("dns: unknown field tag " + tag)
		}
		f := field{index: i, kind: k}
		for _, o := range parts[1:] {
			switch o {
			case "compress":
				f.compress = true
			case "canon":
				f.canon = true
			}
		}
		fs = append(fs, f)
	}
	plans.Store(t, fs)
	return fs
}

// compressor remembers where names were written so later names can point
// back at them (RFC 1035 section 4.1.4).
type compressor struct{ m map[string]int }

// compressionKey is the lower-cased wire form of a name suffix; the length
// bytes keep label boundaries, since labels may contain any byte.
func compressionKey(labels []string) string {
	var k strings.Builder
	for _, l := range labels {
		k.WriteByte(byte(len(l)))
		k.WriteString(lowerASCII(l))
	}
	return k.String()
}

func packName(b []byte, n Name, c *compressor, lower bool) ([]byte, error) {
	labels := n.Labels()
	if n != Root && labels == nil && n != "" {
		return nil, fmt.Errorf("dns: bad name %q", n)
	}
	if n.WireLen() > 255 {
		return nil, ErrNameTooLong
	}
	for i := range labels {
		if c != nil {
			key := compressionKey(labels[i:])
			if off, ok := c.m[key]; ok {
				return append(b, byte(0xC0|off>>8), byte(off)), nil
			}
			if len(b) < 0x3FFF {
				c.m[key] = len(b)
			}
		}
		l := labels[i]
		if len(l) > 63 {
			return nil, ErrLabelTooLong
		}
		b = append(b, byte(len(l)))
		if lower {
			l = lowerASCII(l)
		}
		b = append(b, l...)
	}
	return append(b, 0), nil
}

// unpackName reads a possibly compressed name starting at off. Pointers
// must point strictly backwards, which rules out loops.
func unpackName(msg []byte, off int) (Name, int, error) {
	var labels []string
	end := -1
	limit := off
	total := 1
	for hops := 0; ; hops++ {
		if off >= len(msg) || hops > 127 {
			return "", 0, ErrShort
		}
		c := int(msg[off])
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				n, err := FromLabels(labels)
				return n, end, err
			}
			if off+1+c > len(msg) {
				return "", 0, ErrShort
			}
			total += c + 1
			if total > 255 {
				return "", 0, ErrNameTooLong
			}
			labels = append(labels, string(msg[off+1:off+1+c]))
			off += 1 + c
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, ErrShort
			}
			ptr := (c&0x3F)<<8 | int(msg[off+1])
			if end < 0 {
				end = off + 2
			}
			if ptr >= limit {
				return "", 0, errors.New("dns: compression pointer does not point backwards")
			}
			limit = ptr
			off = ptr
		default:
			return "", 0, errors.New("dns: reserved label type")
		}
	}
}

func packRData(b []byte, d RData, c *compressor, canonical bool) ([]byte, error) {
	if u, ok := d.(*Unknown); ok {
		return append(b, u.Data...), nil
	}
	v := reflect.ValueOf(d).Elem()
	var err error
	for _, f := range planOf(v.Type()) {
		fv := v.Field(f.index)
		switch f.kind {
		case kName:
			cc := c
			if !f.compress {
				cc = nil
			}
			b, err = packName(b, fv.Interface().(Name), cc, canonical && f.canon)
			if err != nil {
				return nil, err
			}
		case kU8:
			b = append(b, uint8(fv.Uint()))
		case kU16, kType:
			b = binary.BigEndian.AppendUint16(b, uint16(fv.Uint()))
		case kU32, kTime:
			b = binary.BigEndian.AppendUint32(b, uint32(fv.Uint()))
		case kU48:
			x := fv.Uint()
			b = append(b, byte(x>>40), byte(x>>32), byte(x>>24), byte(x>>16), byte(x>>8), byte(x))
		case kA:
			a := fv.Interface().(netip.Addr)
			if !a.Is4() {
				return nil, errors.New("dns: A record needs an IPv4 address")
			}
			x := a.As4()
			b = append(b, x[:]...)
		case kAAAA:
			a := fv.Interface().(netip.Addr)
			if !a.Is6() {
				return nil, errors.New("dns: AAAA record needs an IPv6 address")
			}
			x := a.As16()
			b = append(b, x[:]...)
		case kTXT:
			ss := fv.Interface().([]string)
			if len(ss) == 0 {
				return nil, errors.New("dns: TXT needs at least one string")
			}
			for _, s := range ss {
				if b, err = packCS(b, s); err != nil {
					return nil, err
				}
			}
		case kCS:
			if b, err = packCS(b, fv.String()); err != nil {
				return nil, err
			}
		case kRest:
			b = append(b, fv.String()...)
		case kHex, kB64:
			b = append(b, fv.Bytes()...)
		case kHex8, kB32Hex8:
			x := fv.Bytes()
			if len(x) > 255 {
				return nil, errors.New("dns: field longer than 255 bytes")
			}
			b = append(b, byte(len(x)))
			b = append(b, x...)
		case kB64Len16:
			x := fv.Bytes()
			b = binary.BigEndian.AppendUint16(b, uint16(len(x)))
			b = append(b, x...)
		case kBitmap:
			b = packBitmap(b, fv.Interface().([]Type))
		case kSvc:
			if b, err = packSvc(b, fv.Interface().([]SvcParam)); err != nil {
				return nil, err
			}
		case kOpt:
			for _, o := range fv.Interface().([]Option) {
				b = binary.BigEndian.AppendUint16(b, o.Code)
				b = binary.BigEndian.AppendUint16(b, uint16(len(o.Data)))
				b = append(b, o.Data...)
			}
		}
	}
	return b, nil
}

func packCS(b []byte, s string) ([]byte, error) {
	if len(s) > 255 {
		return nil, errors.New("dns: character-string longer than 255 bytes")
	}
	b = append(b, byte(len(s)))
	return append(b, s...), nil
}

func packBitmap(b []byte, types []Type) []byte {
	ts := slices.Clone(types)
	slices.Sort(ts)
	ts = slices.Compact(ts)
	for i := 0; i < len(ts); {
		win := ts[i] >> 8
		var bits [32]byte
		n := 0
		for ; i < len(ts) && ts[i]>>8 == win; i++ {
			lo := int(ts[i] & 0xFF)
			bits[lo/8] |= 0x80 >> (lo % 8)
			n = lo/8 + 1
		}
		b = append(b, byte(win), byte(n))
		b = append(b, bits[:n]...)
	}
	return b
}

func unpackBitmap(d []byte) ([]Type, error) {
	var ts []Type
	last := -1
	for len(d) > 0 {
		if len(d) < 2 {
			return nil, ErrShort
		}
		win, n := int(d[0]), int(d[1])
		if win <= last || n == 0 || n > 32 || len(d) < 2+n {
			return nil, errors.New("dns: bad type bitmap")
		}
		last = win
		for i := 0; i < n; i++ {
			for j := 0; j < 8; j++ {
				if d[2+i]&(0x80>>j) != 0 {
					ts = append(ts, Type(win<<8|i*8+j))
				}
			}
		}
		d = d[2+n:]
	}
	return ts, nil
}

// unpackRData decodes RDATA occupying msg[off:end]. Names may point into
// the rest of msg.
func unpackRData(t Type, msg []byte, off, end int) (RData, error) {
	d := newRData(t)
	if d == nil {
		return &Unknown{T: t, Data: slices.Clone(msg[off:end])}, nil
	}
	v := reflect.ValueOf(d).Elem()
	for _, f := range planOf(v.Type()) {
		fv := v.Field(f.index)
		need := func(n int) error {
			if off+n > end {
				return ErrShort
			}
			return nil
		}
		switch f.kind {
		case kName:
			n, o, err := unpackName(msg[:end], off)
			if err != nil {
				return nil, err
			}
			fv.SetString(string(n))
			off = o
		case kU8:
			if err := need(1); err != nil {
				return nil, err
			}
			fv.SetUint(uint64(msg[off]))
			off++
		case kU16, kType:
			if err := need(2); err != nil {
				return nil, err
			}
			fv.SetUint(uint64(binary.BigEndian.Uint16(msg[off:])))
			off += 2
		case kU32, kTime:
			if err := need(4); err != nil {
				return nil, err
			}
			fv.SetUint(uint64(binary.BigEndian.Uint32(msg[off:])))
			off += 4
		case kU48:
			if err := need(6); err != nil {
				return nil, err
			}
			var x uint64
			for i := 0; i < 6; i++ {
				x = x<<8 | uint64(msg[off+i])
			}
			fv.SetUint(x)
			off += 6
		case kA:
			if err := need(4); err != nil {
				return nil, err
			}
			fv.Set(reflect.ValueOf(netip.AddrFrom4([4]byte(msg[off : off+4]))))
			off += 4
		case kAAAA:
			if err := need(16); err != nil {
				return nil, err
			}
			fv.Set(reflect.ValueOf(netip.AddrFrom16([16]byte(msg[off : off+16]))))
			off += 16
		case kTXT:
			var ss []string
			for off < end {
				s, o, err := unpackCS(msg, off, end)
				if err != nil {
					return nil, err
				}
				ss = append(ss, s)
				off = o
			}
			if len(ss) == 0 {
				return nil, ErrShort
			}
			fv.Set(reflect.ValueOf(ss))
		case kCS:
			s, o, err := unpackCS(msg, off, end)
			if err != nil {
				return nil, err
			}
			fv.SetString(s)
			off = o
		case kRest:
			fv.SetString(string(msg[off:end]))
			off = end
		case kHex, kB64:
			fv.SetBytes(slices.Clone(msg[off:end]))
			off = end
		case kHex8, kB32Hex8:
			if err := need(1); err != nil {
				return nil, err
			}
			n := int(msg[off])
			if err := need(1 + n); err != nil {
				return nil, err
			}
			fv.SetBytes(slices.Clone(msg[off+1 : off+1+n]))
			off += 1 + n
		case kB64Len16:
			if err := need(2); err != nil {
				return nil, err
			}
			n := int(binary.BigEndian.Uint16(msg[off:]))
			if err := need(2 + n); err != nil {
				return nil, err
			}
			fv.SetBytes(slices.Clone(msg[off+2 : off+2+n]))
			off += 2 + n
		case kBitmap:
			ts, err := unpackBitmap(msg[off:end])
			if err != nil {
				return nil, err
			}
			fv.Set(reflect.ValueOf(ts))
			off = end
		case kSvc:
			ps, err := unpackSvc(msg[off:end])
			if err != nil {
				return nil, err
			}
			fv.Set(reflect.ValueOf(ps))
			off = end
		case kOpt:
			var os []Option
			for off < end {
				if err := need(4); err != nil {
					return nil, err
				}
				code := binary.BigEndian.Uint16(msg[off:])
				n := int(binary.BigEndian.Uint16(msg[off+2:]))
				if err := need(4 + n); err != nil {
					return nil, err
				}
				os = append(os, Option{Code: code, Data: slices.Clone(msg[off+4 : off+4+n])})
				off += 4 + n
			}
			fv.Set(reflect.ValueOf(os))
		}
	}
	if off != end {
		return nil, fmt.Errorf("dns: %d trailing bytes in %s RDATA", end-off, t)
	}
	return d, nil
}

func unpackCS(msg []byte, off, end int) (string, int, error) {
	if off >= end {
		return "", 0, ErrShort
	}
	n := int(msg[off])
	if off+1+n > end {
		return "", 0, ErrShort
	}
	return string(msg[off+1 : off+1+n]), off + 1 + n, nil
}

// PackRData encodes RDATA without compression. With canonical set, names
// in the fields RFC 4034 section 6.2 lists are lower-cased.
func PackRData(d RData, canonical bool) ([]byte, error) {
	return packRData(nil, d, nil, canonical)
}

// UnpackRData decodes standalone RDATA (no compression pointers).
func UnpackRData(t Type, data []byte) (RData, error) {
	return unpackRData(t, data, 0, len(data))
}

// RDataEqual compares two RDATA values by canonical wire form.
func RDataEqual(a, b RData) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.Type() != b.Type() {
		return false
	}
	x, err1 := PackRData(a, true)
	y, err2 := PackRData(b, true)
	return err1 == nil && err2 == nil && string(x) == string(y)
}
