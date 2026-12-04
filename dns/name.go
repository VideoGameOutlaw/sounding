// Package dns implements the DNS wire format: names, resource records,
// messages with name compression, EDNS(0) options and the presentation
// (master file) form of every record type it knows.
package dns

import (
	"errors"
	"strconv"
	"strings"
)

// Name is a fully qualified domain name in presentation form, with a
// trailing dot. Special bytes inside labels are escaped as in RFC 1035:
// "\." for a dot inside a label and "\DDD" for unprintable bytes.
type Name string

// Root is the name of the DNS root.
const Root Name = "."

// Errors reported while building or parsing names.
var (
	ErrLabelTooLong = errors.New("dns: label longer than 63 bytes")
	ErrNameTooLong  = errors.New("dns: name longer than 255 bytes")
	ErrEmptyLabel   = errors.New("dns: empty label")
	ErrBadEscape    = errors.New("dns: bad escape in name")
)

// ParseName reads a name in presentation form. A name without a trailing
// dot is relative to origin; "@" is origin itself.
func ParseName(s string, origin Name) (Name, error) {
	if s == "@" {
		if origin == "" {
			return "", errors.New("dns: @ without origin")
		}
		return origin, nil
	}
	if s == "." {
		return Root, nil
	}
	if s == "" {
		return "", ErrEmptyLabel
	}
	labels, abs, err := splitPresentation(s)
	if err != nil {
		return "", err
	}
	if !abs {
		if origin == "" {
			return "", errors.New("dns: relative name without origin")
		}
		labels = append(labels, origin.Labels()...)
	}
	return FromLabels(labels)
}

// MustName is ParseName for constants; it panics on a malformed name.
func MustName(s string) Name {
	n, err := ParseName(s, Root)
	if err != nil {
		panic(err)
	}
	return n
}

func splitPresentation(s string) (labels []string, abs bool, err error) {
	var cur []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+1 >= len(s) {
				return nil, false, ErrBadEscape
			}
			if isDigit(s[i+1]) {
				if i+3 >= len(s) || !isDigit(s[i+2]) || !isDigit(s[i+3]) {
					return nil, false, ErrBadEscape
				}
				v, _ := strconv.Atoi(s[i+1 : i+4])
				if v > 255 {
					return nil, false, ErrBadEscape
				}
				cur = append(cur, byte(v))
				i += 3
			} else {
				cur = append(cur, s[i+1])
				i++
			}
		case c == '.':
			if len(cur) == 0 {
				return nil, false, ErrEmptyLabel
			}
			labels = append(labels, string(cur))
			cur = cur[:0]
			if i == len(s)-1 {
				abs = true
			}
		default:
			cur = append(cur, c)
		}
	}
	if len(cur) > 0 {
		labels = append(labels, string(cur))
	}
	return labels, abs, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// FromLabels builds a name from raw (unescaped) labels, checking lengths.
func FromLabels(labels []string) (Name, error) {
	if len(labels) == 0 {
		return Root, nil
	}
	total := 1
	var b strings.Builder
	for _, l := range labels {
		if l == "" {
			return "", ErrEmptyLabel
		}
		if len(l) > 63 {
			return "", ErrLabelTooLong
		}
		total += len(l) + 1
		writeLabel(&b, l)
		b.WriteByte('.')
	}
	if total > 255 {
		return "", ErrNameTooLong
	}
	return Name(b.String()), nil
}

func writeLabel(b *strings.Builder, l string) {
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c <= ' ' || c >= 0x7f:
			b.WriteByte('\\')
			s := strconv.Itoa(int(c))
			for len(s) < 3 {
				s = "0" + s
			}
			b.WriteString(s)
		default:
			b.WriteByte(c)
		}
	}
}

// Labels returns the raw labels of n, leftmost first. The root has none.
func (n Name) Labels() []string {
	if n == Root || n == "" {
		return nil
	}
	l, _, err := splitPresentation(string(n))
	if err != nil {
		return nil
	}
	return l
}

// LabelCount is the number of labels, not counting the root.
func (n Name) LabelCount() int { return len(n.Labels()) }

// String returns the presentation form.
func (n Name) String() string { return string(n) }

// Lower returns n with ASCII letters folded to lower case.
func (n Name) Lower() Name { return Name(lowerASCII(string(n))) }

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// Equal compares names case-insensitively (ASCII only, as DNS requires).
func (n Name) Equal(m Name) bool {
	if len(n) != len(m) {
		return n.Lower() == m.Lower()
	}
	return lowerASCII(string(n)) == lowerASCII(string(m))
}

// Parent strips the leftmost label. The parent of the root is the root.
func (n Name) Parent() Name {
	l := n.Labels()
	if len(l) == 0 {
		return Root
	}
	p, _ := FromLabels(l[1:])
	return p
}

// Suffix keeps the rightmost k labels of n.
func (n Name) Suffix(k int) Name {
	l := n.Labels()
	if k >= len(l) {
		return n
	}
	p, _ := FromLabels(l[len(l)-k:])
	return p
}

// IsSubdomainOf reports whether n equals parent or lies below it.
func (n Name) IsSubdomainOf(parent Name) bool {
	nl, pl := n.Labels(), parent.Labels()
	if len(pl) > len(nl) {
		return false
	}
	off := len(nl) - len(pl)
	for i := range pl {
		if lowerASCII(nl[off+i]) != lowerASCII(pl[i]) {
			return false
		}
	}
	return true
}

// IsWildcard reports whether the leftmost label is "*".
func (n Name) IsWildcard() bool {
	l := n.Labels()
	return len(l) > 0 && l[0] == "*"
}

// Prepend adds a label on the left.
func (n Name) Prepend(label string) (Name, error) {
	return FromLabels(append([]string{label}, n.Labels()...))
}

// WireLen is the length of the uncompressed wire form.
func (n Name) WireLen() int {
	t := 1
	for _, l := range n.Labels() {
		t += len(l) + 1
	}
	return t
}

// Compare orders names canonically (RFC 4034 section 6.1): label by label
// from the right, each label compared as lower-cased bytes.
func Compare(a, b Name) int {
	al, bl := a.Labels(), b.Labels()
	i, j := len(al)-1, len(bl)-1
	for i >= 0 && j >= 0 {
		x, y := lowerASCII(al[i]), lowerASCII(bl[j])
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
		i--
		j--
	}
	switch {
	case i < 0 && j < 0:
		return 0
	case i < 0:
		return -1
	default:
		return 1
	}
}

// CommonSuffix returns the longest common ancestor of a and b.
func CommonSuffix(a, b Name) Name {
	al, bl := a.Labels(), b.Labels()
	k := 0
	for k < len(al) && k < len(bl) && lowerASCII(al[len(al)-1-k]) == lowerASCII(bl[len(bl)-1-k]) {
		k++
	}
	return a.Suffix(k)
}
