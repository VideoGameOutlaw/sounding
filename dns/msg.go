package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Header holds the fixed fields of a message. Rcode holds the full
// extended code; its upper eight bits travel in the OPT record.
type Header struct {
	ID                 uint16
	Response           bool
	Opcode             Opcode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	Zero               bool
	AuthenticData      bool
	CheckingDisabled   bool
	Rcode              Rcode
}

// Question is an entry of the question section.
type Question struct {
	Name  Name
	Type  Type
	Class Class
}

func (q Question) String() string {
	return fmt.Sprintf("%s %s %s", q.Name, q.Class, q.Type)
}

// Msg is a complete DNS message.
type Msg struct {
	Header
	Question []Question
	Answer   []RR
	Ns       []RR
	Extra    []RR
}

// Limits on what Unpack accepts, to bound memory for hostile input.
const (
	MaxMsgSize   = 65535
	maxRRs       = 4096
	headerLength = 12
)

// NewQuery builds a query with RD clear and an EDNS(0) record.
func NewQuery(id uint16, name Name, t Type) *Msg {
	m := &Msg{Header: Header{ID: id}, Question: []Question{{Name: name, Type: t, Class: ClassINET}}}
	m.SetEDNS(1232, false)
	return m
}

// Pack encodes m with name compression.
func (m *Msg) Pack() ([]byte, error) { return m.pack(true) }

func (m *Msg) pack(compress bool) ([]byte, error) {
	b := make([]byte, headerLength, 512)
	binary.BigEndian.PutUint16(b, m.ID)
	var f uint16
	if m.Response {
		f |= 1 << 15
	}
	f |= uint16(m.Opcode&0xF) << 11
	set := func(v bool, bit uint) {
		if v {
			f |= 1 << bit
		}
	}
	set(m.Authoritative, 10)
	set(m.Truncated, 9)
	set(m.RecursionDesired, 8)
	set(m.RecursionAvailable, 7)
	set(m.Zero, 6)
	set(m.AuthenticData, 5)
	set(m.CheckingDisabled, 4)
	f |= uint16(m.Rcode & 0xF)
	binary.BigEndian.PutUint16(b[2:], f)
	if opt := m.OPT(); opt != nil {
		opt.TTL = opt.TTL&0x00FFFFFF | uint32(m.Rcode>>4)<<24
	} else if m.Rcode > 0xF {
		return nil, errors.New("dns: extended rcode needs an OPT record")
	}
	counts := []int{len(m.Question), len(m.Answer), len(m.Ns), len(m.Extra)}
	for i, c := range counts {
		if c > 65535 {
			return nil, errors.New("dns: section too large")
		}
		binary.BigEndian.PutUint16(b[4+2*i:], uint16(c))
	}
	var c *compressor
	if compress {
		c = &compressor{m: map[string]int{}}
	}
	var err error
	for _, q := range m.Question {
		if b, err = packName(b, q.Name, c, false); err != nil {
			return nil, err
		}
		b = binary.BigEndian.AppendUint16(b, uint16(q.Type))
		b = binary.BigEndian.AppendUint16(b, uint16(q.Class))
	}
	for _, sec := range [][]RR{m.Answer, m.Ns, m.Extra} {
		for i := range sec {
			if b, err = packRR(b, &sec[i], c); err != nil {
				return nil, err
			}
		}
	}
	if len(b) > MaxMsgSize {
		return nil, errors.New("dns: message larger than 65535 bytes")
	}
	return b, nil
}

func packRR(b []byte, r *RR, c *compressor) ([]byte, error) {
	var err error
	if b, err = packName(b, r.Name, c, false); err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, uint16(r.Type))
	b = binary.BigEndian.AppendUint16(b, uint16(r.Class))
	b = binary.BigEndian.AppendUint32(b, r.TTL)
	lenAt := len(b)
	b = append(b, 0, 0)
	if r.Data != nil {
		if r.Data.Type() != r.Type {
			return nil, fmt.Errorf("dns: record type %s carries %s data", r.Type, r.Data.Type())
		}
		if b, err = packRData(b, r.Data, c, false); err != nil {
			return nil, err
		}
	}
	n := len(b) - lenAt - 2
	if n > 65535 {
		return nil, errors.New("dns: RDATA too long")
	}
	binary.BigEndian.PutUint16(b[lenAt:], uint16(n))
	return b, nil
}

// Unpack decodes a message. It never panics on malformed input and keeps
// allocations proportional to the input size.
func (m *Msg) Unpack(b []byte) error {
	if len(b) < headerLength {
		return ErrShort
	}
	if len(b) > MaxMsgSize {
		return errors.New("dns: message too long")
	}
	*m = Msg{}
	m.ID = binary.BigEndian.Uint16(b)
	f := binary.BigEndian.Uint16(b[2:])
	m.Response = f&(1<<15) != 0
	m.Opcode = Opcode(f>>11) & 0xF
	m.Authoritative = f&(1<<10) != 0
	m.Truncated = f&(1<<9) != 0
	m.RecursionDesired = f&(1<<8) != 0
	m.RecursionAvailable = f&(1<<7) != 0
	m.Zero = f&(1<<6) != 0
	m.AuthenticData = f&(1<<5) != 0
	m.CheckingDisabled = f&(1<<4) != 0
	m.Rcode = Rcode(f & 0xF)
	var counts [4]int
	total := 0
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
		total += counts[i]
	}
	if total > maxRRs || counts[0]*5 > len(b) {
		return errors.New("dns: section counts exceed message size")
	}
	off := headerLength
	for i := 0; i < counts[0]; i++ {
		n, o, err := unpackName(b, off)
		if err != nil {
			return err
		}
		if o+4 > len(b) {
			return ErrShort
		}
		m.Question = append(m.Question, Question{Name: n, Type: Type(binary.BigEndian.Uint16(b[o:])), Class: Class(binary.BigEndian.Uint16(b[o+2:]))})
		off = o + 4
	}
	secs := []*[]RR{&m.Answer, &m.Ns, &m.Extra}
	for s, sec := range secs {
		for i := 0; i < counts[s+1]; i++ {
			r, o, err := unpackRR(b, off)
			if err != nil {
				return err
			}
			*sec = append(*sec, r)
			off = o
		}
	}
	if off != len(b) {
		return fmt.Errorf("dns: %d trailing bytes after message", len(b)-off)
	}
	nopt := 0
	for _, r := range m.Extra {
		if r.Type == TypeOPT {
			nopt++
			if r.Name != Root {
				return errors.New("dns: OPT owner must be the root")
			}
			m.Rcode |= Rcode(r.TTL>>24) << 4
		}
	}
	if nopt > 1 {
		return errors.New("dns: more than one OPT record")
	}
	return nil
}

func unpackRR(b []byte, off int) (RR, int, error) {
	n, o, err := unpackName(b, off)
	if err != nil {
		return RR{}, 0, err
	}
	if o+10 > len(b) {
		return RR{}, 0, ErrShort
	}
	r := RR{Name: n}
	r.Type = Type(binary.BigEndian.Uint16(b[o:]))
	r.Class = Class(binary.BigEndian.Uint16(b[o+2:]))
	r.TTL = binary.BigEndian.Uint32(b[o+4:])
	l := int(binary.BigEndian.Uint16(b[o+8:]))
	o += 10
	if o+l > len(b) {
		return RR{}, 0, ErrShort
	}
	if l > 0 || r.Type == TypeOPT {
		if r.Data, err = unpackRData(r.Type, b, o, o+l); err != nil {
			return RR{}, 0, fmt.Errorf("%s %s: %w", n, r.Type, err)
		}
	}
	return r, o + l, nil
}

// OPT returns the message's OPT record, or nil.
func (m *Msg) OPT() *RR {
	for i := range m.Extra {
		if m.Extra[i].Type == TypeOPT {
			return &m.Extra[i]
		}
	}
	return nil
}

// SetEDNS adds or replaces the OPT record.
func (m *Msg) SetEDNS(udpSize uint16, do bool) *RR {
	o := m.OPT()
	if o == nil {
		m.Extra = append(m.Extra, RR{Name: Root, Type: TypeOPT, Data: &OPT{}})
		o = &m.Extra[len(m.Extra)-1]
	}
	o.Class = Class(udpSize)
	o.TTL &^= 1 << 15
	if do {
		o.TTL |= 1 << 15
	}
	return o
}

// DO reports whether the DNSSEC OK bit is set.
func (m *Msg) DO() bool {
	o := m.OPT()
	return o != nil && o.TTL&(1<<15) != 0
}

// UDPSize is the advertised EDNS buffer size, or 512 without EDNS.
func (m *Msg) UDPSize() int {
	o := m.OPT()
	if o == nil || o.Class < 512 {
		return 512
	}
	return int(o.Class)
}

// EDNSVersion returns the EDNS version, or -1 without OPT.
func (m *Msg) EDNSVersion() int {
	o := m.OPT()
	if o == nil {
		return -1
	}
	return int(o.TTL >> 16 & 0xFF)
}

// Option returns the first EDNS option with the given code.
func (m *Msg) Option(code uint16) (Option, bool) {
	if o := m.OPT(); o != nil {
		if d, ok := o.Data.(*OPT); ok {
			for _, x := range d.Options {
				if x.Code == code {
					return x, true
				}
			}
		}
	}
	return Option{}, false
}

// AddOption appends an EDNS option, creating the OPT record if needed.
func (m *Msg) AddOption(opt Option) {
	o := m.OPT()
	if o == nil {
		o = m.SetEDNS(1232, false)
	}
	d, ok := o.Data.(*OPT)
	if !ok {
		d = &OPT{}
		o.Data = d
	}
	d.Options = append(d.Options, opt)
}

// Reply starts a response to q: same ID, opcode, question and RD bit.
func (m *Msg) Reply() *Msg {
	r := &Msg{Header: Header{ID: m.ID, Response: true, Opcode: m.Opcode, RecursionDesired: m.RecursionDesired, CheckingDisabled: m.CheckingDisabled}}
	r.Question = append(r.Question, m.Question...)
	return r
}

// Truncate drops records until the packed message fits in size bytes,
// setting TC if anything from the answer or authority had to go. Additional
// records are dropped first; the OPT record is always kept.
func (m *Msg) Truncate(size int) ([]byte, error) {
	b, err := m.Pack()
	if err != nil || len(b) <= size {
		return b, err
	}
	var opt []RR
	if o := m.OPT(); o != nil {
		opt = []RR{*o}
	}
	t := *m
	t.Extra = opt
	if b, err = t.Pack(); err != nil || len(b) <= size {
		return b, err
	}
	t.Truncated = true
	for len(t.Answer)+len(t.Ns) > 0 {
		if len(t.Ns) > 0 {
			t.Ns = t.Ns[:len(t.Ns)-1]
		} else {
			t.Answer = t.Answer[:len(t.Answer)-1]
		}
		if b, err = t.Pack(); err != nil || len(b) <= size {
			return b, err
		}
	}
	return t.Pack()
}

// String renders the message in a dig-like layout.
func (m *Msg) String() string {
	var b strings.Builder
	var flags []string
	for _, f := range []struct {
		on   bool
		name string
	}{{m.Response, "qr"}, {m.Authoritative, "aa"}, {m.Truncated, "tc"}, {m.RecursionDesired, "rd"},
		{m.RecursionAvailable, "ra"}, {m.AuthenticData, "ad"}, {m.CheckingDisabled, "cd"}} {
		if f.on {
			flags = append(flags, f.name)
		}
	}
	fmt.Fprintf(&b, ";; opcode: %s, status: %s, id: %d\n;; flags: %s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
		m.Opcode, m.Rcode, m.ID, strings.Join(flags, " "), len(m.Question), len(m.Answer), len(m.Ns), len(m.Extra))
	if o := m.OPT(); o != nil {
		fmt.Fprintf(&b, ";; EDNS: version %d, udp %d", m.EDNSVersion(), m.UDPSize())
		if m.DO() {
			b.WriteString(", do")
		}
		if d, ok := o.Data.(*OPT); ok {
			for _, x := range d.Options {
				b.WriteString("; " + optionString(x))
			}
		}
		b.WriteByte('\n')
	}
	b.WriteString(";; QUESTION\n")
	for _, q := range m.Question {
		b.WriteString(";" + q.String() + "\n")
	}
	for i, sec := range [][]RR{m.Answer, m.Ns, m.Extra} {
		var rs []RR
		for _, r := range sec {
			if r.Type != TypeOPT {
				rs = append(rs, r)
			}
		}
		if len(rs) == 0 {
			continue
		}
		b.WriteString([]string{";; ANSWER\n", ";; AUTHORITY\n", ";; ADDITIONAL\n"}[i])
		for _, r := range rs {
			b.WriteString(r.String() + "\n")
		}
	}
	return b.String()
}
