package dns

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// One example of every typed record, in the presentation form this
// package prints. Each must survive text -> wire -> text unchanged.
var examples = []struct {
	t    Type
	text string
}{
	{TypeA, "192.0.2.1"},
	{TypeAAAA, "2001:db8::1"},
	{TypeNS, "ns1.example."},
	{TypeCNAME, "target.example."},
	{TypeDNAME, "other.example."},
	{TypePTR, "host.example."},
	{TypeSOA, "ns.example. hostmaster.example. 2026120301 7200 3600 1209600 300"},
	{TypeMX, "10 mail.example."},
	{TypeTXT, `"v=spf1 -all" "second \"quoted\" part" "\009tab"`},
	{TypeSRV, "0 5 5060 sip.example."},
	{TypeNAPTR, `100 10 "S" "SIP+D2U" "" _sip._udp.example.`},
	{TypeCAA, `0 "issue" "ca.example; account=1"`},
	{TypeSVCB, `1 svc.example. alpn="h2,h3" port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech=AQID ipv6hint=2001:db8::1`},
	{TypeHTTPS, `1 . mandatory=alpn alpn="h2" no-default-alpn key667="hello"`},
	{TypeTLSA, "3 1 1 0C72AC70B745AC19998811B131D662C9AC69DBDBE7CB23E5B514B56664C5D3D6"},
	{TypeSSHFP, "4 2 123456789ABCDEF67890123456789ABCDEF67890123456789ABCDEF123456789"},
	{TypeDS, "60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"},
	{TypeDNSKEY, "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="},
	{TypeRRSIG, "A 13 2 3600 20261231000000 20261201000000 60485 example. AAECAwQFBgc="},
	{TypeNSEC, "host.example. A RRSIG NSEC TYPE1234"},
	{TypeNSEC3, "1 1 12 AABBCCDD 2t7b4g4vsa5smi47k61mv5bv1a22bojr A RRSIG"},
	{TypeNSEC3, "1 0 0 - 2vptu5timamqttgl4luu9kg21e0aor3s NS"},
	{TypeNSEC3PARAM, "1 0 10 AABB"},
}

func TestPresentationRoundTrip(t *testing.T) {
	for _, ex := range examples {
		r := MustRR("owner.example.", 300, ex.t, ex.text)
		if got := RDataString(r.Data); got != ex.text {
			t.Errorf("%s text: got %q want %q", ex.t, got, ex.text)
		}
		w, err := PackRData(r.Data, false)
		if err != nil {
			t.Fatalf("%s pack: %v", ex.t, err)
		}
		d, err := UnpackRData(ex.t, w)
		if err != nil {
			t.Fatalf("%s unpack: %v", ex.t, err)
		}
		if got := RDataString(d); got != ex.text {
			t.Errorf("%s wire: got %q want %q", ex.t, got, ex.text)
		}
		// The RFC 3597 generic form of known types converts back.
		gen := `\# ` + strconv.Itoa(len(w)) + " " + hex.EncodeToString(w)
		g := MustRR("owner.example.", 300, ex.t, gen)
		if !RDataEqual(g.Data, r.Data) {
			t.Errorf("%s generic form differs", ex.t)
		}
	}
}

func TestUnknownTypeRFC3597(t *testing.T) {
	r := MustRR("x.example.", 60, Type(65280), `\# 4 0A000001`)
	if r.Type.String() != "TYPE65280" || RDataString(r.Data) != `\# 4 0a000001` {
		t.Fatalf("got %s", r)
	}
	// RFC 3597 section 5: an A record in generic form equals the typed one.
	a := MustRR("x.example.", 60, TypeA, `\# 4 0A000001`)
	if a.Data.(*A).Addr != netip.MustParseAddr("10.0.0.1") {
		t.Fatal(a)
	}
	if _, err := New("x.example.", 60, TypeA, `\# 5 0A00000101`); err == nil {
		t.Fatal("A with 5 bytes must be rejected")
	}
}

func TestNames(t *testing.T) {
	n, err := ParseName(`a\.b.c\032d.example`, MustName("org."))
	if err != nil {
		t.Fatal(err)
	}
	if n != `a\.b.c\032d.example.org.` || n.LabelCount() != 4 || n.Labels()[0] != "a.b" || n.Labels()[1] != "c d" {
		t.Fatalf("got %q %q", n, n.Labels())
	}
	if !MustName("WWW.Example.").Equal("www.example.") || !MustName("a.b.example.").IsSubdomainOf("EXAMPLE.") {
		t.Fatal("case-insensitive comparison failed")
	}
	if _, err := ParseName(strings.Repeat("a", 64)+".", Root); err == nil {
		t.Fatal("64-byte label accepted")
	}
	long := strings.Repeat("abcdefghi.", 26) // 260 bytes on the wire
	if _, err := ParseName(long, Root); err == nil {
		t.Fatal("over-long name accepted")
	}
	// RFC 4034 section 6.1 example ordering.
	order := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.",
		"z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i := 1; i < len(order); i++ {
		if Compare(MustName(order[i-1]), MustName(order[i])) >= 0 {
			t.Errorf("%s should sort before %s", order[i-1], order[i])
		}
	}
}

func TestCompressionAndPointerLoops(t *testing.T) {
	m := &Msg{Header: Header{ID: 7, Response: true}, Question: []Question{{"www.example.com.", TypeA, ClassINET}}}
	for i := 0; i < 3; i++ {
		m.Answer = append(m.Answer, MustRR("www.example.com.", 60, TypeCNAME, "web.example.com."))
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := m.pack(false)
	if len(b) >= len(u)-40 {
		t.Fatalf("compression saved too little: %d vs %d", len(b), len(u))
	}
	// A pointer to itself must be rejected rather than loop.
	loop := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}
	var x Msg
	if err := x.Unpack(loop); err == nil {
		t.Fatal("self-pointer accepted")
	}
	// A pointer forward to a later name is refused too.
	fwd := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 18, 0, 1, 0, 1, 1, 'a', 0}
	if err := x.Unpack(fwd); err == nil {
		t.Fatal("forward pointer accepted")
	}
}

func TestEDNSOptions(t *testing.T) {
	m := NewQuery(1, "example.", TypeA)
	m.SetEDNS(4096, true)
	m.AddOption(MarshalECS(netip.MustParsePrefix("198.51.100.77/24"), 0))
	m.AddOption(CookieOption([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, nil))
	m.AddOption(EDEOption(EDEDNSSECBogus, "bad"))
	m.AddOption(Option{Code: OptionPadding, Data: make([]byte, 20)})
	m.Rcode = RcodeBadCookie
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var u Msg
	if err := u.Unpack(b); err != nil {
		t.Fatal(err)
	}
	if !u.DO() || u.UDPSize() != 4096 || u.Rcode != RcodeBadCookie {
		t.Fatalf("EDNS header lost: %v", u.String())
	}
	o, _ := u.Option(OptionECS)
	e, err := ParseECS(o)
	if err != nil || e.Prefix.String() != "198.51.100.0/24" || len(o.Data) != 7 {
		t.Fatalf("ECS: %v %v", e, err)
	}
	if !strings.Contains(u.String(), "EDE 6") || !strings.Contains(u.String(), "PADDING 20") {
		t.Fatal(u.String())
	}
}

func TestTruncate(t *testing.T) {
	m := &Msg{Header: Header{ID: 9, Response: true}, Question: []Question{{"big.example.", TypeTXT, ClassINET}}}
	for i := 0; i < 20; i++ {
		m.Answer = append(m.Answer, MustRR("big.example.", 60, TypeTXT, `"`+strings.Repeat("x", 100)+`"`))
	}
	m.SetEDNS(512, false)
	b, err := m.Truncate(512)
	if err != nil || len(b) > 512 {
		t.Fatal(len(b), err)
	}
	var u Msg
	if err := u.Unpack(b); err != nil || !u.Truncated || u.OPT() == nil {
		t.Fatalf("truncated reply: tc=%v opt=%v err=%v", u.Truncated, u.OPT() != nil, err)
	}
}

// RandomMsg builds a random but valid message; used by the property test
// and the fuzz seed corpus.
func RandomMsg(r *rand.Rand) *Msg {
	m := &Msg{Header: Header{ID: uint16(r.Uint32()), Response: r.IntN(2) == 0, Opcode: Opcode(r.IntN(6)),
		Authoritative: r.IntN(2) == 0, RecursionDesired: r.IntN(2) == 0, Rcode: Rcode(r.IntN(11))}}
	names := []string{"example.", "a.example.", "B.a.example.", `we\.ird.example.`, "x.y.z.test."}
	pick := func() Name { return MustName(names[r.IntN(len(names))]) }
	m.Question = []Question{{pick(), KnownTypes()[r.IntN(len(KnownTypes()))], ClassINET}}
	n := r.IntN(12)
	for i := 0; i < n; i++ {
		ex := examples[r.IntN(len(examples))]
		rr := MustRR(string(pick()), r.Uint32N(86400), ex.t, ex.text)
		switch r.IntN(3) {
		case 0:
			m.Answer = append(m.Answer, rr)
		case 1:
			m.Ns = append(m.Ns, rr)
		default:
			m.Extra = append(m.Extra, rr)
		}
	}
	if r.IntN(2) == 0 {
		m.Extra = append(m.Extra, RR{Name: "unk.example.", Type: Type(65000 + r.IntN(500)), Class: ClassINET, Data: &Unknown{T: 0, Data: []byte{1, 2}}})
		m.Extra[len(m.Extra)-1].Data.(*Unknown).T = m.Extra[len(m.Extra)-1].Type
	}
	if r.IntN(2) == 0 {
		m.SetEDNS(uint16(512+r.IntN(4000)), r.IntN(2) == 0)
	}
	return m
}

func TestRandomMessagesRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 2000; i++ {
		m := RandomMsg(r)
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var u Msg
		if err := u.Unpack(b); err != nil {
			t.Fatalf("unpack %d: %v\n%s", i, err, m)
		}
		if u.String() != m.String() {
			t.Fatalf("round trip %d differs:\n%s\n---\n%s", i, m, &u)
		}
		b2, _ := u.Pack()
		if !bytes.Equal(b, b2) {
			t.Fatalf("re-pack %d not byte-identical", i)
		}
	}
}

func FuzzUnpack(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 20; i++ {
		b, _ := RandomMsg(r).Pack()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var m Msg
		if m.Unpack(b) != nil {
			return
		}
		p, err := m.Pack()
		if err != nil {
			return // e.g. unsorted SvcParams are refused on output only
		}
		var u Msg
		if err := u.Unpack(p); err != nil {
			t.Fatalf("repacked message fails to parse: %v", err)
		}
		if u.String() != m.String() {
			t.Fatalf("decode/encode/decode changed the message")
		}
	})
}

// Labels may contain any byte, including zero, so the compression table
// must not confuse ["a\x00", "b"] with ["a", "\x00b"].
func TestCompressionKeysKeepLabelBoundaries(t *testing.T) {
	n1, _ := FromLabels([]string{"a\x00", "b"})
	n2, _ := FromLabels([]string{"a", "\x00b"})
	m := &Msg{Question: []Question{{Name: n1, Type: TypeA, Class: ClassINET}, {Name: n2, Type: TypeA, Class: ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var got Msg
	if err := got.Unpack(b); err != nil {
		t.Fatal(err)
	}
	if got.Question[0].Name != n1 || got.Question[1].Name != n2 {
		t.Fatalf("got %q and %q, want %q and %q", got.Question[0].Name, got.Question[1].Name, n1, n2)
	}
}
