package dns

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Token is one word of master file text. S keeps escapes as written; a
// quoted token has its quotes removed and Quoted set.
type Token struct {
	S      string
	Quoted bool
}

// Tokenize splits one logical line of RDATA into tokens. Parentheses are
// treated as blanks and a semicolon starts a comment.
func Tokenize(s string) ([]Token, error) {
	var toks []Token
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '(' || c == ')':
			i++
		case c == ';':
			return toks, nil
		case c == '"':
			j := i + 1
			var b strings.Builder
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' && j+1 < len(s) {
					b.WriteByte(s[j])
					j++
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, errors.New("dns: unterminated quoted string")
			}
			toks = append(toks, Token{S: b.String(), Quoted: true})
			i = j + 1
		default:
			j := i
			inq := false
			for ; j < len(s); j++ {
				d := s[j]
				if d == '\\' && j+1 < len(s) {
					j++
					continue
				}
				if d == '"' {
					inq = !inq
					continue
				}
				if !inq && (d == ' ' || d == '\t' || d == '\n' || d == '\r' || d == '(' || d == ')' || d == ';') {
					break
				}
			}
			toks = append(toks, Token{S: s[i:j]})
			i = j
		}
	}
	return toks, nil
}

// unescapeString resolves \DDD and \c escapes.
func unescapeString(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", ErrBadEscape
		}
		if isDigit(s[i+1]) {
			if i+3 >= len(s) || !isDigit(s[i+2]) || !isDigit(s[i+3]) {
				return "", ErrBadEscape
			}
			v, _ := strconv.Atoi(s[i+1 : i+4])
			if v > 255 {
				return "", ErrBadEscape
			}
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String(), nil
}

func escapeCS(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < ' ' || c >= 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func quoteString(s string) string { return `"` + escapeCS(s) + `"` }

var b32 = base32.HexEncoding.WithPadding(base32.NoPadding)

// Base32Hex encodes NSEC3 hashes the way they appear in owner names.
func Base32Hex(b []byte) string { return strings.ToLower(b32.EncodeToString(b)) }

// DecodeBase32Hex reverses Base32Hex, accepting either case.
func DecodeBase32Hex(s string) ([]byte, error) { return b32.DecodeString(strings.ToUpper(s)) }

const timeLayout = "20060102150405"

// RDataString prints RDATA in presentation form.
func RDataString(d RData) string {
	if u, ok := d.(*Unknown); ok {
		if len(u.Data) == 0 {
			return `\# 0`
		}
		return `\# ` + strconv.Itoa(len(u.Data)) + " " + hex.EncodeToString(u.Data)
	}
	v := reflect.ValueOf(d).Elem()
	var parts []string
	for _, f := range planOf(v.Type()) {
		fv := v.Field(f.index)
		switch f.kind {
		case kName:
			parts = append(parts, fv.String())
		case kU8, kU16, kU32, kU48:
			parts = append(parts, strconv.FormatUint(fv.Uint(), 10))
		case kType:
			parts = append(parts, Type(fv.Uint()).String())
		case kTime:
			parts = append(parts, time.Unix(int64(fv.Uint()), 0).UTC().Format(timeLayout))
		case kA, kAAAA:
			parts = append(parts, fv.Interface().(netip.Addr).String())
		case kTXT:
			for _, s := range fv.Interface().([]string) {
				parts = append(parts, quoteString(s))
			}
		case kCS, kRest:
			parts = append(parts, quoteString(fv.String()))
		case kHex:
			if fv.Len() > 0 {
				parts = append(parts, strings.ToUpper(hex.EncodeToString(fv.Bytes())))
			}
		case kHex8:
			if fv.Len() == 0 {
				parts = append(parts, "-")
			} else {
				parts = append(parts, strings.ToUpper(hex.EncodeToString(fv.Bytes())))
			}
		case kB32Hex8:
			parts = append(parts, Base32Hex(fv.Bytes()))
		case kB64:
			if fv.Len() > 0 {
				parts = append(parts, base64.StdEncoding.EncodeToString(fv.Bytes()))
			}
		case kB64Len16:
			if fv.Len() == 0 {
				parts = append(parts, "-")
			} else {
				parts = append(parts, base64.StdEncoding.EncodeToString(fv.Bytes()))
			}
		case kBitmap:
			for _, t := range fv.Interface().([]Type) {
				parts = append(parts, t.String())
			}
		case kSvc:
			for _, p := range fv.Interface().([]SvcParam) {
				if p.Key == 2 {
					parts = append(parts, svcKeyName(p.Key))
				} else {
					parts = append(parts, svcKeyName(p.Key)+"="+svcValueString(p))
				}
			}
		case kOpt:
			for _, o := range fv.Interface().([]Option) {
				parts = append(parts, optionString(o))
			}
		}
	}
	return strings.Join(parts, " ")
}

// ParseRData reads presentation-form RDATA of type t. Relative names are
// completed with origin. The RFC 3597 generic form "\# len hex" is accepted
// for every type and converted to the typed form when the type is known.
func ParseRData(t Type, toks []Token, origin Name) (RData, error) {
	if len(toks) > 0 && toks[0].S == `\#` && !toks[0].Quoted {
		if len(toks) < 2 {
			return nil, errors.New(`dns: \# needs a length`)
		}
		n, err := strconv.Atoi(toks[1].S)
		if err != nil || n < 0 || n > 65535 {
			return nil, errors.New(`dns: bad \# length`)
		}
		var hx strings.Builder
		for _, tk := range toks[2:] {
			hx.WriteString(tk.S)
		}
		data, err := hex.DecodeString(hx.String())
		if err != nil || len(data) != n {
			return nil, errors.New(`dns: \# data does not match its length`)
		}
		return UnpackRData(t, data)
	}
	d := newRData(t)
	if d == nil || t == TypeOPT || t == TypeTSIG {
		return nil, fmt.Errorf("dns: no presentation form for %s; use \\# generic syntax", t)
	}
	v := reflect.ValueOf(d).Elem()
	plan := planOf(v.Type())
	next := func() (Token, error) {
		if len(toks) == 0 {
			return Token{}, fmt.Errorf("dns: %s RDATA is missing fields", t)
		}
		tk := toks[0]
		toks = toks[1:]
		return tk, nil
	}
	rest := func() string {
		var b strings.Builder
		for _, tk := range toks {
			b.WriteString(tk.S)
		}
		toks = nil
		return b.String()
	}
	for _, f := range plan {
		fv := v.Field(f.index)
		switch f.kind {
		case kName:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			n, err := ParseName(tk.S, origin)
			if err != nil {
				return nil, err
			}
			fv.SetString(string(n))
		case kU8, kU16, kU32, kU48:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			bits := map[fieldKind]int{kU8: 8, kU16: 16, kU32: 32, kU48: 48}[f.kind]
			x, err := strconv.ParseUint(tk.S, 10, bits)
			if err != nil && f.kind == kU32 && t == TypeSOA {
				var v uint32
				v, err = ParseTTL(tk.S) // SOA timers may use units
				x = uint64(v)
			}
			if err != nil {
				return nil, fmt.Errorf("dns: bad number %q in %s", tk.S, t)
			}
			fv.SetUint(x)
		case kType:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			tt, ok := ParseType(tk.S)
			if !ok {
				return nil, fmt.Errorf("dns: unknown type %q", tk.S)
			}
			fv.SetUint(uint64(tt))
		case kTime:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			if len(tk.S) == 14 {
				tm, err := time.Parse(timeLayout, tk.S)
				if err != nil {
					return nil, err
				}
				fv.SetUint(uint64(uint32(tm.Unix())))
			} else {
				x, err := strconv.ParseUint(tk.S, 10, 32)
				if err != nil {
					return nil, fmt.Errorf("dns: bad time %q", tk.S)
				}
				fv.SetUint(x)
			}
		case kA, kAAAA:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			a, err := netip.ParseAddr(tk.S)
			if err != nil || (f.kind == kA) != a.Is4() || a.Zone() != "" {
				return nil, fmt.Errorf("dns: bad address %q", tk.S)
			}
			fv.Set(reflect.ValueOf(a))
		case kTXT:
			if len(toks) == 0 {
				return nil, errors.New("dns: TXT needs a string")
			}
			var ss []string
			for _, tk := range toks {
				s, err := unescapeString(tk.S)
				if err != nil {
					return nil, err
				}
				if len(s) > 255 {
					return nil, errors.New("dns: character-string longer than 255 bytes")
				}
				ss = append(ss, s)
			}
			toks = nil
			fv.Set(reflect.ValueOf(ss))
		case kCS, kRest:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			s, err := unescapeString(tk.S)
			if err != nil {
				return nil, err
			}
			if f.kind == kCS && len(s) > 255 {
				return nil, errors.New("dns: character-string longer than 255 bytes")
			}
			fv.SetString(s)
		case kHex:
			b, err := hex.DecodeString(rest())
			if err != nil {
				return nil, err
			}
			fv.SetBytes(b)
		case kHex8:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			var b []byte
			if tk.S != "-" {
				if b, err = hex.DecodeString(tk.S); err != nil {
					return nil, err
				}
			}
			fv.SetBytes(b)
		case kB32Hex8:
			tk, err := next()
			if err != nil {
				return nil, err
			}
			b, err := DecodeBase32Hex(tk.S)
			if err != nil {
				return nil, err
			}
			fv.SetBytes(b)
		case kB64:
			b, err := base64.StdEncoding.DecodeString(rest())
			if err != nil {
				return nil, err
			}
			fv.SetBytes(b)
		case kBitmap:
			var ts []Type
			for _, tk := range toks {
				tt, ok := ParseType(tk.S)
				if !ok {
					return nil, fmt.Errorf("dns: unknown type %q in bitmap", tk.S)
				}
				ts = append(ts, tt)
			}
			toks = nil
			fv.Set(reflect.ValueOf(ts))
		case kSvc:
			var ps []SvcParam
			for _, tk := range toks {
				p, err := parseSvcParam(tk.S)
				if err != nil {
					return nil, err
				}
				ps = append(ps, p)
			}
			toks = nil
			sortSvc(ps)
			fv.Set(reflect.ValueOf(ps))
		}
	}
	if len(toks) > 0 {
		return nil, fmt.Errorf("dns: extra text %q after %s RDATA", toks[0].S, t)
	}
	return d, nil
}

func sortSvc(ps []SvcParam) {
	for i := 1; i < len(ps); i++ {
		for j := i; j > 0 && ps[j].Key < ps[j-1].Key; j-- {
			ps[j], ps[j-1] = ps[j-1], ps[j]
		}
	}
}

// ParseTTL reads a TTL in seconds or BIND units such as 1h30m or 2W.
func ParseTTL(s string) (uint32, error) {
	if s == "" {
		return 0, errors.New("dns: empty TTL")
	}
	if v, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(v), nil
	}
	var total, cur uint64
	seen := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			cur = cur*10 + uint64(c-'0')
			seen = true
			if cur > 1<<32 {
				return 0, errors.New("TTL too large")
			}
			continue
		}
		if !seen {
			return 0, fmt.Errorf("bad TTL %q", s)
		}
		mult := map[byte]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[c|0x20]
		if mult == 0 {
			return 0, fmt.Errorf("bad TTL unit in %q", s)
		}
		total += cur * mult
		cur, seen = 0, false
	}
	if seen {
		return 0, fmt.Errorf("TTL %q has a trailing number without a unit", s)
	}
	if total > 1<<32-1 {
		return 0, errors.New("TTL too large")
	}
	return uint32(total), nil
}
