package dns

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// EDNS(0) option codes.
const (
	OptionECS        uint16 = 8  // client subnet, RFC 7871
	OptionCookie     uint16 = 10 // RFC 7873
	OptionKeepalive  uint16 = 11 // RFC 7828
	OptionPadding    uint16 = 12 // RFC 7830
	OptionExtendedEr uint16 = 15 // extended DNS errors, RFC 8914
)

// Extended DNS error codes used by this module (RFC 8914 section 4).
const (
	EDEOther            = 0
	EDEDNSSECIndeterm   = 5
	EDEDNSSECBogus      = 6
	EDESignatureExpired = 7
	EDEDNSKEYMissing    = 9
	EDERRSIGsMissing    = 10
	EDEStaleAnswer      = 3
	EDENoReachableAuth  = 22
	EDEProhibited       = 18
)

// Option is one EDNS(0) option.
type Option struct {
	Code uint16
	Data []byte
}

// ECS is the decoded client subnet option.
type ECS struct {
	Source, Scope uint8
	Prefix        netip.Prefix
}

// MarshalECS encodes a client subnet option, truncating the address to
// the source prefix length as RFC 7871 section 6 requires.
func MarshalECS(p netip.Prefix, scope uint8) Option {
	p = p.Masked()
	fam := uint16(1)
	addr := p.Addr().AsSlice()
	if p.Addr().Is6() {
		fam = 2
	}
	n := (p.Bits() + 7) / 8
	d := binary.BigEndian.AppendUint16(nil, fam)
	d = append(d, byte(p.Bits()), scope)
	d = append(d, addr[:n]...)
	return Option{Code: OptionECS, Data: d}
}

// ParseECS decodes a client subnet option.
func ParseECS(o Option) (ECS, error) {
	d := o.Data
	if len(d) < 4 {
		return ECS{}, ErrShort
	}
	fam, src, scope := binary.BigEndian.Uint16(d), d[2], d[3]
	var full []byte
	switch fam {
	case 1:
		full = make([]byte, 4)
	case 2:
		full = make([]byte, 16)
	default:
		return ECS{}, errors.New("dns: unknown ECS family")
	}
	if int(src) > len(full)*8 || len(d)-4 != (int(src)+7)/8 {
		return ECS{}, errors.New("dns: bad ECS length")
	}
	copy(full, d[4:])
	a, _ := netip.AddrFromSlice(full)
	p := netip.PrefixFrom(a, int(src))
	if p.Masked() != p {
		return ECS{}, errors.New("dns: ECS address has bits beyond the prefix")
	}
	return ECS{Source: src, Scope: scope, Prefix: p}, nil
}

// CookieOption builds a COOKIE option from an 8-byte client cookie and an
// optional 8 to 32 byte server cookie.
func CookieOption(client [8]byte, server []byte) Option {
	return Option{Code: OptionCookie, Data: append(client[:], server...)}
}

// ParseCookie splits a COOKIE option and checks the RFC 7873 lengths.
func ParseCookie(o Option) (client [8]byte, server []byte, err error) {
	n := len(o.Data)
	if n != 8 && (n < 16 || n > 40) {
		return client, nil, errors.New("dns: bad cookie length")
	}
	copy(client[:], o.Data)
	return client, o.Data[8:], nil
}

// EDEOption builds an extended DNS error.
func EDEOption(code uint16, text string) Option {
	return Option{Code: OptionExtendedEr, Data: append(binary.BigEndian.AppendUint16(nil, code), text...)}
}

func optionString(o Option) string {
	switch o.Code {
	case OptionECS:
		if e, err := ParseECS(o); err == nil {
			return fmt.Sprintf("ECS %s/%d", e.Prefix.Addr(), e.Scope)
		}
	case OptionCookie:
		if c, s, err := ParseCookie(o); err == nil {
			return "COOKIE " + hex.EncodeToString(c[:]) + hex.EncodeToString(s)
		}
	case OptionPadding:
		return "PADDING " + strconv.Itoa(len(o.Data))
	case OptionExtendedEr:
		if len(o.Data) >= 2 {
			return fmt.Sprintf("EDE %d %q", binary.BigEndian.Uint16(o.Data), o.Data[2:])
		}
	}
	return fmt.Sprintf("OPT%d %s", o.Code, hex.EncodeToString(o.Data))
}

// SvcParam is one SVCB/HTTPS key-value pair (RFC 9460).
type SvcParam struct {
	Key   uint16
	Value []byte
}

var svcKeys = []string{"mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint"}

func svcKeyName(k uint16) string {
	if int(k) < len(svcKeys) {
		return svcKeys[k]
	}
	return "key" + strconv.Itoa(int(k))
}

func parseSvcKey(s string) (uint16, bool) {
	for i, k := range svcKeys {
		if k == s {
			return uint16(i), true
		}
	}
	if strings.HasPrefix(s, "key") {
		v, err := strconv.ParseUint(s[3:], 10, 16)
		return uint16(v), err == nil
	}
	return 0, false
}

func packSvc(b []byte, ps []SvcParam) ([]byte, error) {
	for i, p := range ps {
		if i > 0 && p.Key <= ps[i-1].Key {
			return nil, errors.New("dns: SvcParams must be in strictly increasing key order")
		}
		b = binary.BigEndian.AppendUint16(b, p.Key)
		b = binary.BigEndian.AppendUint16(b, uint16(len(p.Value)))
		b = append(b, p.Value...)
	}
	return b, nil
}

func unpackSvc(d []byte) ([]SvcParam, error) {
	var ps []SvcParam
	for len(d) > 0 {
		if len(d) < 4 {
			return nil, ErrShort
		}
		k, n := binary.BigEndian.Uint16(d), int(binary.BigEndian.Uint16(d[2:]))
		if len(d) < 4+n {
			return nil, ErrShort
		}
		if len(ps) > 0 && k <= ps[len(ps)-1].Key {
			return nil, errors.New("dns: SvcParams out of order")
		}
		ps = append(ps, SvcParam{Key: k, Value: slices.Clone(d[4 : 4+n])})
		d = d[4+n:]
	}
	return ps, nil
}

func svcValueString(p SvcParam) string {
	v := p.Value
	switch p.Key {
	case 0:
		var ks []string
		for i := 0; i+1 < len(v); i += 2 {
			ks = append(ks, svcKeyName(binary.BigEndian.Uint16(v[i:])))
		}
		return strings.Join(ks, ",")
	case 1:
		var as []string
		for len(v) > 0 && int(v[0]) < len(v) {
			as = append(as, strings.ReplaceAll(escapeCS(string(v[1:1+v[0]])), ",", `\,`))
			v = v[1+v[0]:]
		}
		return `"` + strings.Join(as, ",") + `"`
	case 3:
		if len(v) == 2 {
			return strconv.Itoa(int(binary.BigEndian.Uint16(v)))
		}
	case 4, 6:
		step := 4
		if p.Key == 6 {
			step = 16
		}
		var as []string
		for i := 0; i+step <= len(v); i += step {
			a, _ := netip.AddrFromSlice(v[i : i+step])
			as = append(as, a.String())
		}
		return strings.Join(as, ",")
	case 5:
		return base64.StdEncoding.EncodeToString(v)
	}
	return quoteString(string(v))
}

func parseSvcParam(tok string) (SvcParam, error) {
	key, val, hasVal := strings.Cut(tok, "=")
	k, ok := parseSvcKey(key)
	if !ok {
		return SvcParam{}, fmt.Errorf("dns: unknown SvcParam key %q", key)
	}
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = val[1 : len(val)-1]
	}
	p := SvcParam{Key: k}
	switch k {
	case 0:
		for _, s := range strings.Split(val, ",") {
			kk, ok := parseSvcKey(s)
			if !ok {
				return p, fmt.Errorf("dns: bad mandatory key %q", s)
			}
			p.Value = binary.BigEndian.AppendUint16(p.Value, kk)
		}
	case 1:
		for _, part := range splitUnescapedComma(val) {
			a, err := unescapeString(part)
			if err != nil {
				return p, err
			}
			if a == "" || len(a) > 255 {
				return p, errors.New("dns: bad alpn id")
			}
			p.Value = append(p.Value, byte(len(a)))
			p.Value = append(p.Value, a...)
		}
	case 2:
		if hasVal {
			return p, errors.New("dns: no-default-alpn takes no value")
		}
	case 3:
		n, err := strconv.ParseUint(val, 10, 16)
		if err != nil {
			return p, err
		}
		p.Value = binary.BigEndian.AppendUint16(nil, uint16(n))
	case 4, 6:
		for _, s := range strings.Split(val, ",") {
			a, err := netip.ParseAddr(s)
			if err != nil || (k == 4) != a.Is4() {
				return p, fmt.Errorf("dns: bad address hint %q", s)
			}
			p.Value = append(p.Value, a.AsSlice()...)
		}
	case 5:
		d, err := base64.StdEncoding.DecodeString(val)
		if err != nil {
			return p, err
		}
		p.Value = d
	default:
		raw, err := unescapeString(val)
		if err != nil {
			return p, err
		}
		p.Value = []byte(raw)
	}
	return p, nil
}

// splitUnescapedComma splits an alpn list at commas that are not escaped.
// A comma inside an alpn id is written as "\,".
func splitUnescapedComma(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == ',' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}
