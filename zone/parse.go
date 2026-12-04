package zone

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Limits that keep a hostile master file from exhausting memory.
const (
	maxIncludeDepth = 8
	maxRecords      = 1 << 20
	maxInput        = 64 << 20
)

// ParseError locates a problem in a master file.
type ParseError struct {
	File string
	Line int
	Err  error
}

func (e *ParseError) Error() string { return fmt.Sprintf("%s:%d: %v", e.File, e.Line, e.Err) }
func (e *ParseError) Unwrap() error { return e.Err }

type line struct {
	toks  []dns.Token
	blank bool // began with white space: owner is the previous one
	no    int
}

// lex splits master file text into logical lines. Parentheses continue a
// line across newlines; ";" starts a comment; quotes protect blanks.
func lex(src string) ([]line, error) {
	var out []line
	cur := line{no: 1}
	depth, no := 0, 1
	atStart := true
	flush := func() {
		if len(cur.toks) > 0 {
			out = append(out, cur)
		}
		cur = line{no: no}
		atStart = true
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			no++
			i++
			if depth == 0 {
				flush()
			}
		case c == ' ' || c == '\t' || c == '\r':
			if atStart && depth == 0 && len(cur.toks) == 0 {
				cur.blank = true
			}
			i++
		case c == ';':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '(':
			depth++
			i++
		case c == ')':
			if depth == 0 {
				return nil, &ParseError{Line: no, Err: errors.New("unbalanced )")}
			}
			depth--
			i++
		case c == '"':
			j := i + 1
			var b strings.Builder
			for ; j < len(src) && src[j] != '"'; j++ {
				if src[j] == '\\' && j+1 < len(src) {
					b.WriteByte(src[j])
					j++
				}
				if src[j] == '\n' {
					no++
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, &ParseError{Line: no, Err: errors.New("unterminated string")}
			}
			cur.toks = append(cur.toks, dns.Token{S: b.String(), Quoted: true})
			atStart = false
			i = j + 1
		default:
			j := i
			inq := false
			for ; j < len(src); j++ {
				d := src[j]
				if d == '\\' && j+1 < len(src) {
					j++
					continue
				}
				if d == '"' {
					inq = !inq
					continue
				}
				if !inq && strings.IndexByte(" \t\r\n();", d) >= 0 {
					break
				}
			}
			if j > len(src) {
				j = len(src)
			}
			cur.toks = append(cur.toks, dns.Token{S: src[i:j]})
			atStart = false
			i = j
		}
	}
	if depth != 0 {
		return nil, &ParseError{Line: no, Err: errors.New("unbalanced (")}
	}
	flush()
	return out, nil
}

// Parser reads master files. Includes are resolved inside FS only, so a
// zone file cannot read files outside the directory it was given.
type Parser struct {
	FS         fs.FS
	DefaultTTL uint32
	records    []dns.RR
}

// Parse reads a zone from src. fsys may be nil, which disables $INCLUDE.
func Parse(src string, origin dns.Name, fsys fs.FS) (*Zone, error) {
	p := &Parser{FS: fsys, DefaultTTL: 3600}
	rs, err := p.Records(src, origin, "zone")
	if err != nil {
		return nil, err
	}
	z := New(origin)
	for _, r := range rs {
		if err := z.Add(r); err != nil {
			return nil, err
		}
	}
	if _, ok := z.SOA(); !ok {
		return nil, fmt.Errorf("zone: %s has no SOA record", origin)
	}
	return z, nil
}

// ParseFile reads name from fsys.
func ParseFile(fsys fs.FS, name string, origin dns.Name) (*Zone, error) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	return Parse(string(b), origin, fsys)
}

// ParseReader reads a zone from r with includes disabled.
func ParseReader(r io.Reader, origin dns.Name) (*Zone, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxInput))
	if err != nil {
		return nil, err
	}
	return Parse(string(b), origin, nil)
}

// Records parses src and returns its records in file order.
func (p *Parser) Records(src string, origin dns.Name, file string) ([]dns.RR, error) {
	p.records = nil
	if err := p.parse(src, origin, file, 0); err != nil {
		return nil, err
	}
	return p.records, nil
}

func (p *Parser) parse(src string, origin dns.Name, file string, depth int) error {
	if len(src) > maxInput {
		return &ParseError{File: file, Err: errors.New("input too large")}
	}
	lines, err := lex(src)
	if err != nil {
		var pe *ParseError
		if errors.As(err, &pe) {
			pe.File = file
		}
		return err
	}
	ttl := p.DefaultTTL
	haveTTL := false
	var owner dns.Name
	fail := func(no int, format string, a ...any) error {
		return &ParseError{File: file, Line: no, Err: fmt.Errorf(format, a...)}
	}
	for _, l := range lines {
		t := l.toks
		if !t[0].Quoted && strings.HasPrefix(t[0].S, "$") {
			switch strings.ToUpper(t[0].S) {
			case "$ORIGIN":
				if len(t) != 2 {
					return fail(l.no, "$ORIGIN needs one name")
				}
				n, err := dns.ParseName(t[1].S, origin)
				if err != nil {
					return fail(l.no, "%v", err)
				}
				origin = n
			case "$TTL":
				if len(t) != 2 {
					return fail(l.no, "$TTL needs one value")
				}
				v, err := ParseTTL(t[1].S)
				if err != nil {
					return fail(l.no, "%v", err)
				}
				ttl, haveTTL = v, true
			case "$INCLUDE":
				if len(t) < 2 || len(t) > 3 {
					return fail(l.no, "$INCLUDE needs a file and an optional origin")
				}
				if p.FS == nil {
					return fail(l.no, "$INCLUDE is disabled")
				}
				if depth >= maxIncludeDepth {
					return fail(l.no, "$INCLUDE nested too deeply")
				}
				name := path.Clean(t[1].S)
				if !fs.ValidPath(name) {
					return fail(l.no, "$INCLUDE path %q leaves the zone directory", t[1].S)
				}
				b, err := fs.ReadFile(p.FS, name)
				if err != nil {
					return fail(l.no, "%v", err)
				}
				inc := origin
				if len(t) == 3 {
					if inc, err = dns.ParseName(t[2].S, origin); err != nil {
						return fail(l.no, "%v", err)
					}
				}
				// RFC 1035: an included file does not change the
				// includer's origin; its own $ORIGIN stays local.
				if err := p.parse(string(b), inc, name, depth+1); err != nil {
					return err
				}
			default:
				return fail(l.no, "unknown directive %s", t[0].S)
			}
			continue
		}
		if !l.blank {
			n, err := dns.ParseName(t[0].S, origin)
			if err != nil {
				return fail(l.no, "owner %q: %v", t[0].S, err)
			}
			owner = n
			t = t[1:]
		} else if owner == "" {
			return fail(l.no, "record without an owner")
		}
		rrTTL, class, explicitTTL := ttl, dns.ClassINET, false
		var typ dns.Type
		found := false
		for len(t) > 0 && !found {
			s := t[0].S
			if v, err := ParseTTL(s); err == nil && !t[0].Quoted && isDigitStart(s) {
				rrTTL, explicitTTL = v, true
			} else if c, ok := dns.ParseClass(s); ok && !t[0].Quoted {
				class = c
			} else if tt, ok := dns.ParseType(s); ok && !t[0].Quoted {
				typ, found = tt, true
			} else {
				return fail(l.no, "expected TTL, class or type, got %q", s)
			}
			t = t[1:]
		}
		if !found {
			return fail(l.no, "missing type")
		}
		d, err := dns.ParseRData(typ, t, origin)
		if err != nil {
			return fail(l.no, "%v", err)
		}
		if !explicitTTL && !haveTTL && typ == dns.TypeSOA {
			rrTTL = d.(*dns.SOA).Minimum
		}
		if explicitTTL && !haveTTL {
			ttl = rrTTL // RFC 1035: the last explicit TTL is the default
		}
		if len(p.records) >= maxRecords {
			return fail(l.no, "too many records")
		}
		p.records = append(p.records, dns.RR{Name: owner, Type: typ, Class: class, TTL: rrTTL, Data: d})
	}
	return nil
}

func isDigitStart(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// ParseTTL reads a TTL in seconds or BIND units such as 1h30m or 2W.
func ParseTTL(s string) (uint32, error) { return dns.ParseTTL(s) }
