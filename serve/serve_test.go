package serve

import (
	"context"
	"crypto/tls"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/tsig"
	"github.com/VideoGameOutlaw/sounding/zone"
)

const zoneText = `$ORIGIN example.
@ 300 SOA ns hostmaster 1 3600 600 86400 300
@ 300 NS ns
ns 300 A 127.0.0.1
www 300 A 192.0.2.80
big 300 TXT "` + "%s" + `"
`

func start(t *testing.T) (*auth.Server, map[string]string, *tls.Config) {
	t.Helper()
	var txt []string
	for i := 0; i < 30; i++ {
		txt = append(txt, strings.Repeat("y", 200))
	}
	src := strings.Replace(zoneText, `"%s"`, `"`+strings.Join(txt, `" "`)+`"`, 1)
	z, err := zone.Parse(src, "example.", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := auth.NewServer(z)
	s.TSIGKeys = map[dns.Name][]byte{"upd.key.": []byte("0123456789abcdef0123456789abcdef")}
	cert, roots, err := TestCA()
	if err != nil {
		t.Fatal(err)
	}
	l, err := Start(s, Config{UDP: "127.0.0.1:0", TCP: "127.0.0.1:0", TLS: "127.0.0.1:0", HTTPS: "127.0.0.1:0", Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return s, l.Addrs(), roots
}

func query(t *testing.T, network, addr string, roots *tls.Config, b []byte) []*dns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := Exchange(ctx, network, addr, b, roots)
	if err != nil {
		t.Fatalf("%s: %v", network, err)
	}
	var ms []*dns.Msg
	for _, o := range out {
		var r dns.Msg
		if err := r.Unpack(o); err != nil {
			t.Fatal(err)
		}
		ms = append(ms, &r)
	}
	return ms
}

func packed(m *dns.Msg) []byte {
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func TestTransports(t *testing.T) {
	_, addrs, roots := start(t)
	for _, nw := range []string{"udp", "tcp", "tls", "https"} {
		r := query(t, nw, addrs[nw], roots, packed(dns.NewQuery(7, "www.example.", dns.TypeA)))[0]
		if r.ID != 7 || len(r.Answer) != 1 || r.Answer[0].Data.(*dns.A).Addr.String() != "192.0.2.80" {
			t.Fatalf("%s: %v", nw, r)
		}
	}
}

func TestTruncationAndTCPFallback(t *testing.T) {
	_, addrs, roots := start(t)
	q := &dns.Msg{Header: dns.Header{ID: 9}, Question: []dns.Question{{Name: "big.example.", Type: dns.TypeTXT, Class: dns.ClassINET}}}
	r := query(t, "udp", addrs["udp"], roots, packed(q))[0]
	if !r.Truncated || len(r.Answer) != 0 {
		t.Fatalf("plain DNS over UDP must truncate a 6 kB answer: tc=%v", r.Truncated)
	}
	r = query(t, "tcp", addrs["tcp"], roots, packed(q))[0]
	if r.Truncated || len(r.Answer[0].Data.(*dns.TXT).Txt) != 30 {
		t.Fatal("TCP must carry the whole answer")
	}
}

func TestUpdateIXFRAndAXFR(t *testing.T) {
	s, addrs, roots := start(t)
	key := s.TSIGKeys["upd.key."]
	up := &dns.Msg{Header: dns.Header{ID: 11, Opcode: dns.OpUpdate}, Question: []dns.Question{{Name: "example.", Type: dns.TypeSOA, Class: dns.ClassINET}}}
	up.Answer = []dns.RR{{Name: "new.example.", Type: dns.TypeANY, Class: dns.ClassNONE}} // prerequisite: name not in use
	up.Ns = []dns.RR{dns.MustRR("new.example.", 60, dns.TypeA, "192.0.2.99")}
	// Unsigned updates are refused with NOTAUTH.
	if r := query(t, "tcp", addrs["tcp"], roots, packed(up))[0]; r.Rcode != dns.RcodeNotAuth {
		t.Fatalf("unsigned update: %s", r.Rcode)
	}
	b, mac, err := tsig.Sign(up, "upd.key.", key, uint64(time.Now().Unix()), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := query(t, "tcp", addrs["tcp"], roots, b)[0]
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("signed update: %s", r.Rcode)
	}
	rb, _ := r.Pack()
	if _, _, err := tsig.Verify(rb, s.TSIGKeys, uint64(time.Now().Unix()), mac); err != nil {
		t.Fatalf("response TSIG: %v", err)
	}
	// The same prerequisite now fails: the name exists.
	b, _, _ = tsig.Sign(up, "upd.key.", key, uint64(time.Now().Unix()), nil)
	if r := query(t, "tcp", addrs["tcp"], roots, b)[0]; r.Rcode != dns.RcodeYXDomain {
		t.Fatalf("prerequisite: %s", r.Rcode)
	}
	if s.Zone("example.").Serial() != 2 {
		t.Fatal("serial not bumped")
	}
	// IXFR from serial 1 carries only the change.
	ix := dns.NewQuery(12, "example.", dns.TypeIXFR)
	ix.Ns = []dns.RR{dns.MustRR("example.", 0, dns.TypeSOA, "ns.example. hostmaster.example. 1 1 1 1 1")}
	b, _, _ = tsig.Sign(ix, "upd.key.", key, uint64(time.Now().Unix()), nil)
	var all []dns.RR
	for _, m := range query(t, "tcp", addrs["tcp"], roots, b) {
		all = append(all, m.Answer...)
	}
	if len(all) != 5 || all[1].Data.(*dns.SOA).Serial != 1 || all[2].Type != dns.TypeSOA || all[3].Name != "new.example." {
		t.Fatalf("IXFR body: %v", all)
	}
	ax := dns.NewQuery(13, "example.", dns.TypeAXFR)
	b, _, _ = tsig.Sign(ax, "upd.key.", key, uint64(time.Now().Unix()), nil)
	all = nil
	for _, m := range query(t, "tcp", addrs["tcp"], roots, b) {
		all = append(all, m.Answer...)
	}
	if len(all) != 7 || all[0].Type != dns.TypeSOA || all[6].Type != dns.TypeSOA {
		t.Fatalf("AXFR: %d records", len(all))
	}
	// Without a TSIG the transfer is refused.
	if r := query(t, "tcp", addrs["tcp"], roots, packed(ax))[0]; r.Rcode != dns.RcodeNotAuth {
		t.Fatalf("unsigned AXFR: %s", r.Rcode)
	}
}

func TestNotifyAndRRL(t *testing.T) {
	s, addrs, roots := start(t)
	got := make(chan uint32, 1)
	s.OnNotify(func(_ dns.Name, serial uint32) { got <- serial })
	n := &dns.Msg{Header: dns.Header{ID: 3, Opcode: dns.OpNotify, Authoritative: true}, Question: []dns.Question{{Name: "example.", Type: dns.TypeSOA, Class: dns.ClassINET}}}
	n.Answer = []dns.RR{dns.MustRR("example.", 0, dns.TypeSOA, "ns.example. hostmaster.example. 42 1 1 1 1")}
	if r := query(t, "udp", addrs["udp"], roots, packed(n))[0]; !r.Authoritative || r.Opcode != dns.OpNotify {
		t.Fatal(r)
	}
	if v := <-got; v != 42 {
		t.Fatalf("notify serial %d", v)
	}
	// RRL in process on a fresh server (fields are set before serving):
	// 5 per second, every second limited response slips through truncated.
	s = auth.NewServer(s.Zone("example."))
	clock := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return clock }
	s.RRL = auth.NewRateLimiter(5)
	q := packed(dns.NewQuery(1, "www.example.", dns.TypeA))
	var allowed, slipped, dropped int
	for i := 0; i < 100; i++ {
		out := s.Handle(q, mustAddr("198.51.100.7"), false)
		switch {
		case len(out) == 0:
			dropped++
		default:
			var m dns.Msg
			_ = m.Unpack(out[0])
			if m.Truncated {
				slipped++
			} else {
				allowed++
			}
		}
	}
	if allowed != 5 || slipped != 47 || dropped != 48 {
		t.Fatalf("RRL allowed %d slipped %d dropped %d", allowed, slipped, dropped)
	}
	// Another network is unaffected; TCP is never limited.
	if out := s.Handle(q, mustAddr("203.0.113.1"), false); len(out) != 1 {
		t.Fatal("other network limited")
	}
	if out := s.Handle(q, mustAddr("198.51.100.7"), true); len(out) != 1 {
		t.Fatal("TCP limited")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
