package dns

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Type is an RR type code.
type Type uint16

// Class is an RR class code.
type Class uint16

// Opcode is the four-bit operation code of a message.
type Opcode uint8

// Rcode is a response code. Values above 15 need an OPT record.
type Rcode uint16

// RR types this package understands.
const (
	TypeNone       Type = 0
	TypeA          Type = 1
	TypeNS         Type = 2
	TypeCNAME      Type = 5
	TypeSOA        Type = 6
	TypePTR        Type = 12
	TypeMX         Type = 15
	TypeTXT        Type = 16
	TypeAAAA       Type = 28
	TypeSRV        Type = 33
	TypeNAPTR      Type = 35
	TypeDNAME      Type = 39
	TypeOPT        Type = 41
	TypeDS         Type = 43
	TypeSSHFP      Type = 44
	TypeRRSIG      Type = 46
	TypeNSEC       Type = 47
	TypeDNSKEY     Type = 48
	TypeNSEC3      Type = 50
	TypeNSEC3PARAM Type = 51
	TypeTLSA       Type = 52
	TypeSVCB       Type = 64
	TypeHTTPS      Type = 65
	TypeTSIG       Type = 250
	TypeIXFR       Type = 251
	TypeAXFR       Type = 252
	TypeANY        Type = 255
	TypeCAA        Type = 257
)

// Classes.
const (
	ClassINET Class = 1
	ClassCH   Class = 3
	ClassNONE Class = 254
	ClassANY  Class = 255
)

// Opcodes.
const (
	OpQuery  Opcode = 0
	OpNotify Opcode = 4
	OpUpdate Opcode = 5
)

// Response codes, including the extended ones carried by OPT and TSIG.
const (
	RcodeSuccess   Rcode = 0
	RcodeFormErr   Rcode = 1
	RcodeServFail  Rcode = 2
	RcodeNXDomain  Rcode = 3
	RcodeNotImp    Rcode = 4
	RcodeRefused   Rcode = 5
	RcodeYXDomain  Rcode = 6
	RcodeYXRRSet   Rcode = 7
	RcodeNXRRSet   Rcode = 8
	RcodeNotAuth   Rcode = 9
	RcodeNotZone   Rcode = 10
	RcodeBadVers   Rcode = 16
	RcodeBadSig    Rcode = 16
	RcodeBadKey    Rcode = 17
	RcodeBadTime   Rcode = 18
	RcodeBadCookie Rcode = 23
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR",
	TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV", TypeNAPTR: "NAPTR",
	TypeDNAME: "DNAME", TypeOPT: "OPT", TypeDS: "DS", TypeSSHFP: "SSHFP", TypeRRSIG: "RRSIG",
	TypeNSEC: "NSEC", TypeDNSKEY: "DNSKEY", TypeNSEC3: "NSEC3", TypeNSEC3PARAM: "NSEC3PARAM",
	TypeTLSA: "TLSA", TypeSVCB: "SVCB", TypeHTTPS: "HTTPS", TypeTSIG: "TSIG", TypeIXFR: "IXFR",
	TypeAXFR: "AXFR", TypeANY: "ANY", TypeCAA: "CAA",
}

var typeByName = func() map[string]Type {
	m := map[string]Type{}
	for t, s := range typeNames {
		m[s] = t
	}
	return m
}()

func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// ParseType reads a mnemonic or the RFC 3597 TYPEnnn form.
func ParseType(s string) (Type, bool) {
	u := strings.ToUpper(s)
	if t, ok := typeByName[u]; ok {
		return t, true
	}
	if strings.HasPrefix(u, "TYPE") {
		v, err := strconv.ParseUint(u[4:], 10, 16)
		if err == nil {
			return Type(v), true
		}
	}
	return 0, false
}

func (c Class) String() string {
	switch c {
	case ClassINET:
		return "IN"
	case ClassCH:
		return "CH"
	case ClassNONE:
		return "NONE"
	case ClassANY:
		return "ANY"
	}
	return "CLASS" + strconv.Itoa(int(c))
}

// ParseClass reads a class mnemonic or CLASSnnn.
func ParseClass(s string) (Class, bool) {
	switch u := strings.ToUpper(s); u {
	case "IN":
		return ClassINET, true
	case "CH":
		return ClassCH, true
	case "NONE":
		return ClassNONE, true
	case "ANY":
		return ClassANY, true
	default:
		if strings.HasPrefix(u, "CLASS") {
			v, err := strconv.ParseUint(u[5:], 10, 16)
			if err == nil {
				return Class(v), true
			}
		}
	}
	return 0, false
}

var rcodeNames = map[Rcode]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
	6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS",
	17: "BADKEY", 18: "BADTIME", 23: "BADCOOKIE",
}

func (r Rcode) String() string {
	if s, ok := rcodeNames[r]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(int(r))
}

func (o Opcode) String() string {
	switch o {
	case OpQuery:
		return "QUERY"
	case OpNotify:
		return "NOTIFY"
	case OpUpdate:
		return "UPDATE"
	}
	return "OPCODE" + strconv.Itoa(int(o))
}

// RData is the typed data of a resource record. Each concrete type is a
// struct whose fields carry `dns` tags describing their wire and text form.
type RData interface{ Type() Type }

// A is an IPv4 address record.
type A struct {
	Addr netip.Addr `dns:"a"`
}

// AAAA is an IPv6 address record.
type AAAA struct {
	Addr netip.Addr `dns:"aaaa"`
}

// NS names an authoritative server.
type NS struct {
	Host Name `dns:"name,compress,canon"`
}

// CNAME aliases the owner to Target.
type CNAME struct {
	Target Name `dns:"name,compress,canon"`
}

// DNAME redirects the whole subtree below the owner (RFC 6672).
type DNAME struct {
	Target Name `dns:"name,canon"`
}

// PTR points to another name.
type PTR struct {
	Ptr Name `dns:"name,compress,canon"`
}

// SOA marks the start of a zone of authority.
type SOA struct {
	MName   Name   `dns:"name,compress,canon"`
	RName   Name   `dns:"name,compress,canon"`
	Serial  uint32 `dns:"u32"`
	Refresh uint32 `dns:"u32"`
	Retry   uint32 `dns:"u32"`
	Expire  uint32 `dns:"u32"`
	Minimum uint32 `dns:"u32"`
}

// MX is a mail exchanger.
type MX struct {
	Pref uint16 `dns:"u16"`
	Host Name   `dns:"name,compress,canon"`
}

// TXT holds one or more character strings.
type TXT struct {
	Txt []string `dns:"txt"`
}

// SRV locates a service (RFC 2782).
type SRV struct {
	Priority uint16 `dns:"u16"`
	Weight   uint16 `dns:"u16"`
	Port     uint16 `dns:"u16"`
	Target   Name   `dns:"name,canon"`
}

// NAPTR is a naming authority pointer (RFC 3403).
type NAPTR struct {
	Order       uint16 `dns:"u16"`
	Pref        uint16 `dns:"u16"`
	Flags       string `dns:"cs"`
	Service     string `dns:"cs"`
	Regexp      string `dns:"cs"`
	Replacement Name   `dns:"name,canon"`
}

// CAA restricts certificate issuance (RFC 8659).
type CAA struct {
	Flags uint8  `dns:"u8"`
	Tag   string `dns:"cs"`
	Value string `dns:"rest"`
}

// SVCB binds a service to endpoints (RFC 9460).
type SVCB struct {
	Priority uint16     `dns:"u16"`
	Target   Name       `dns:"name"`
	Params   []SvcParam `dns:"svc"`
}

// HTTPS is SVCB for the https scheme.
type HTTPS struct {
	Priority uint16     `dns:"u16"`
	Target   Name       `dns:"name"`
	Params   []SvcParam `dns:"svc"`
}

// TLSA associates a certificate with a service (RFC 6698).
type TLSA struct {
	Usage    uint8  `dns:"u8"`
	Selector uint8  `dns:"u8"`
	Matching uint8  `dns:"u8"`
	Cert     []byte `dns:"hex"`
}

// SSHFP is an SSH host key fingerprint (RFC 4255).
type SSHFP struct {
	Algorithm uint8  `dns:"u8"`
	FPType    uint8  `dns:"u8"`
	FP        []byte `dns:"hex"`
}

// DS is a delegation signer digest (RFC 4034).
type DS struct {
	KeyTag     uint16 `dns:"u16"`
	Algorithm  uint8  `dns:"u8"`
	DigestType uint8  `dns:"u8"`
	Digest     []byte `dns:"hex"`
}

// DNSKEY is a zone's public key.
type DNSKEY struct {
	Flags     uint16 `dns:"u16"`
	Protocol  uint8  `dns:"u8"`
	Algorithm uint8  `dns:"u8"`
	PublicKey []byte `dns:"b64"`
}

// RRSIG is a signature over an RRset.
type RRSIG struct {
	TypeCovered Type   `dns:"type"`
	Algorithm   uint8  `dns:"u8"`
	Labels      uint8  `dns:"u8"`
	OrigTTL     uint32 `dns:"u32"`
	Expiration  uint32 `dns:"time"`
	Inception   uint32 `dns:"time"`
	KeyTag      uint16 `dns:"u16"`
	Signer      Name   `dns:"name,canon"`
	Signature   []byte `dns:"b64"`
}

// NSEC links to the next owner name in canonical order.
type NSEC struct {
	Next  Name   `dns:"name"`
	Types []Type `dns:"bitmap"`
}

// NSEC3 links hashed owner names (RFC 5155).
type NSEC3 struct {
	HashAlg    uint8  `dns:"u8"`
	Flags      uint8  `dns:"u8"`
	Iterations uint16 `dns:"u16"`
	Salt       []byte `dns:"hex8"`
	NextHashed []byte `dns:"b32hex8"`
	Types      []Type `dns:"bitmap"`
}

// NSEC3PARAM publishes the NSEC3 parameters of a zone.
type NSEC3PARAM struct {
	HashAlg    uint8  `dns:"u8"`
	Flags      uint8  `dns:"u8"`
	Iterations uint16 `dns:"u16"`
	Salt       []byte `dns:"hex8"`
}

// TSIG is a transaction signature (RFC 8945).
type TSIG struct {
	Algorithm  Name   `dns:"name"`
	TimeSigned uint64 `dns:"u48"`
	Fudge      uint16 `dns:"u16"`
	MAC        []byte `dns:"b64len16"`
	OrigID     uint16 `dns:"u16"`
	Error      uint16 `dns:"u16"`
	OtherData  []byte `dns:"b64len16"`
}

// OPT is the EDNS(0) pseudo-record data.
type OPT struct {
	Options []Option `dns:"opt"`
}

// Unknown carries data of a type this package does not interpret, in the
// RFC 3597 generic form.
type Unknown struct {
	T    Type
	Data []byte
}

func (*A) Type() Type          { return TypeA }
func (*AAAA) Type() Type       { return TypeAAAA }
func (*NS) Type() Type         { return TypeNS }
func (*CNAME) Type() Type      { return TypeCNAME }
func (*DNAME) Type() Type      { return TypeDNAME }
func (*PTR) Type() Type        { return TypePTR }
func (*SOA) Type() Type        { return TypeSOA }
func (*MX) Type() Type         { return TypeMX }
func (*TXT) Type() Type        { return TypeTXT }
func (*SRV) Type() Type        { return TypeSRV }
func (*NAPTR) Type() Type      { return TypeNAPTR }
func (*CAA) Type() Type        { return TypeCAA }
func (*SVCB) Type() Type       { return TypeSVCB }
func (*HTTPS) Type() Type      { return TypeHTTPS }
func (*TLSA) Type() Type       { return TypeTLSA }
func (*SSHFP) Type() Type      { return TypeSSHFP }
func (*DS) Type() Type         { return TypeDS }
func (*DNSKEY) Type() Type     { return TypeDNSKEY }
func (*RRSIG) Type() Type      { return TypeRRSIG }
func (*NSEC) Type() Type       { return TypeNSEC }
func (*NSEC3) Type() Type      { return TypeNSEC3 }
func (*NSEC3PARAM) Type() Type { return TypeNSEC3PARAM }
func (*TSIG) Type() Type       { return TypeTSIG }
func (*OPT) Type() Type        { return TypeOPT }
func (u *Unknown) Type() Type  { return u.T }

// newRData returns an empty value of the struct for t, or nil.
func newRData(t Type) RData {
	switch t {
	case TypeA:
		return new(A)
	case TypeAAAA:
		return new(AAAA)
	case TypeNS:
		return new(NS)
	case TypeCNAME:
		return new(CNAME)
	case TypeDNAME:
		return new(DNAME)
	case TypePTR:
		return new(PTR)
	case TypeSOA:
		return new(SOA)
	case TypeMX:
		return new(MX)
	case TypeTXT:
		return new(TXT)
	case TypeSRV:
		return new(SRV)
	case TypeNAPTR:
		return new(NAPTR)
	case TypeCAA:
		return new(CAA)
	case TypeSVCB:
		return new(SVCB)
	case TypeHTTPS:
		return new(HTTPS)
	case TypeTLSA:
		return new(TLSA)
	case TypeSSHFP:
		return new(SSHFP)
	case TypeDS:
		return new(DS)
	case TypeDNSKEY:
		return new(DNSKEY)
	case TypeRRSIG:
		return new(RRSIG)
	case TypeNSEC:
		return new(NSEC)
	case TypeNSEC3:
		return new(NSEC3)
	case TypeNSEC3PARAM:
		return new(NSEC3PARAM)
	case TypeTSIG:
		return new(TSIG)
	case TypeOPT:
		return new(OPT)
	}
	return nil
}

// KnownTypes lists every type with a typed RData, for tests and tools.
func KnownTypes() []Type {
	return []Type{TypeA, TypeNS, TypeCNAME, TypeSOA, TypePTR, TypeMX, TypeTXT, TypeAAAA,
		TypeSRV, TypeNAPTR, TypeDNAME, TypeDS, TypeSSHFP, TypeRRSIG, TypeNSEC, TypeDNSKEY,
		TypeNSEC3, TypeNSEC3PARAM, TypeTLSA, TypeSVCB, TypeHTTPS, TypeCAA}
}

// RR is a resource record. Data may be nil for the empty RDATA used by
// dynamic update deletions.
type RR struct {
	Name  Name
	Type  Type
	Class Class
	TTL   uint32
	Data  RData
}

// New builds an IN-class record from presentation-form RDATA.
func New(name string, ttl uint32, t Type, rdata string) (RR, error) {
	n, err := ParseName(name, Root)
	if err != nil {
		return RR{}, err
	}
	toks, err := Tokenize(rdata)
	if err != nil {
		return RR{}, err
	}
	d, err := ParseRData(t, toks, Root)
	if err != nil {
		return RR{}, err
	}
	return RR{Name: n, Type: t, Class: ClassINET, TTL: ttl, Data: d}, nil
}

// MustRR is New for tests and fixed tables; it panics on error.
func MustRR(name string, ttl uint32, t Type, rdata string) RR {
	r, err := New(name, ttl, t, rdata)
	if err != nil {
		panic(fmt.Sprintf("%s %s %q: %v", name, t, rdata, err))
	}
	return r
}

// String prints the record in master file form.
func (r RR) String() string {
	var b strings.Builder
	b.WriteString(string(r.Name))
	b.WriteByte('\t')
	b.WriteString(strconv.FormatUint(uint64(r.TTL), 10))
	b.WriteByte('\t')
	b.WriteString(r.Class.String())
	b.WriteByte('\t')
	b.WriteString(r.Type.String())
	if r.Data != nil {
		if s := RDataString(r.Data); s != "" {
			b.WriteByte('\t')
			b.WriteString(s)
		}
	}
	return b.String()
}

// Copy returns a deep copy of the record (RDATA is re-decoded).
func (r RR) Copy() RR {
	if r.Data == nil {
		return r
	}
	w, err := PackRData(r.Data, false)
	if err != nil {
		return r
	}
	d, err := UnpackRData(r.Type, w)
	if err != nil {
		return r
	}
	r.Data = d
	return r
}
