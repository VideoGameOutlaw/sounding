package auth

import (
	"net/netip"
	"testing"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Error responses to an EDNS request must carry an OPT record (RFC 6891
// section 7), and a malformed cookie must get a bare FORMERR with no answer
// records (RFC 7873 section 5.2.2).
func TestErrorRepliesKeepEDNS(t *testing.T) {
	s := NewServer(loadRFC4592(t))
	src := netip.MustParseAddr("192.0.2.7")
	ask := func(m *dns.Msg) *dns.Msg {
		t.Helper()
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		out := s.Handle(b, src, false)
		if len(out) != 1 {
			t.Fatalf("%d responses", len(out))
		}
		var r dns.Msg
		if err := r.Unpack(out[0]); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	edns := func(name string, typ dns.Type) *dns.Msg {
		m := dns.NewQuery(7, dns.MustName(name), typ)
		m.SetEDNS(1232, false)
		return m
	}
	notImp := edns("host1.example.", dns.TypeA)
	notImp.Opcode = 3
	twoQ := edns("host1.example.", dns.TypeA)
	twoQ.Question = append(twoQ.Question, twoQ.Question[0])
	for _, c := range []struct {
		name string
		req  *dns.Msg
		rc   dns.Rcode
		tc   bool
	}{
		{"refused", edns("other.test.", dns.TypeA), dns.RcodeRefused, false},
		{"not implemented", notImp, dns.RcodeNotImp, false},
		{"two questions", twoQ, dns.RcodeFormErr, false},
		{"axfr over udp", edns("example.", dns.TypeAXFR), dns.RcodeSuccess, true},
	} {
		r := ask(c.req)
		if r.Rcode != c.rc || r.Truncated != c.tc || r.OPT() == nil {
			t.Errorf("%s: rcode %v tc %v opt %v", c.name, r.Rcode, r.Truncated, r.OPT() != nil)
		}
	}
	bad := edns("host1.example.", dns.TypeA)
	bad.AddOption(dns.Option{Code: dns.OptionCookie, Data: []byte("1234567")})
	r := ask(bad)
	if r.Rcode != dns.RcodeFormErr || len(r.Answer) != 0 || len(r.Ns) != 0 || r.Authoritative || r.OPT() == nil {
		t.Errorf("bad cookie: rcode %v, %d answers, %d authority, aa %v", r.Rcode, len(r.Answer), len(r.Ns), r.Authoritative)
	}
	good := edns("host1.example.", dns.TypeA)
	good.AddOption(dns.Option{Code: dns.OptionCookie, Data: []byte("12345678")})
	r = ask(good)
	if o, ok := r.Option(dns.OptionCookie); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !ok || len(o.Data) != 16 {
		t.Errorf("good cookie: rcode %v, %d answers, cookie %v", r.Rcode, len(r.Answer), ok)
	}
}
