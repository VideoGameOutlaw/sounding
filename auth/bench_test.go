package auth

import (
	"net/netip"
	"testing"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// BenchmarkHandle measures the whole path a UDP query takes inside the
// server: parse, look up, build, pack.
func BenchmarkHandle(b *testing.B) {
	s := NewServer(loadRFC4592(b))
	q, _ := dns.NewQuery(1, "host3.example.", dns.TypeMX).Pack()
	src := netip.MustParseAddr("192.0.2.9")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if len(s.Handle(q, src, false)) != 1 {
			b.Fatal("no answer")
		}
	}
}

func BenchmarkHandleSignedNSEC3(b *testing.B) {
	z, _ := signTestZone(b, &dnssecParams)
	s := NewServer(z)
	q := dns.NewQuery(1, "nope.example.", dns.TypeA)
	q.SetEDNS(4096, true)
	w, _ := q.Pack()
	src := netip.MustParseAddr("192.0.2.9")
	for i := 0; i < b.N; i++ {
		s.Handle(w, src, false)
	}
}

var dnssecParams = dnssec.NSEC3Params{Iterations: 0}
