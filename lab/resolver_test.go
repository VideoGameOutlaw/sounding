package lab

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/resolver"
)

func count(res resolver.Result, kind string) int {
	n := 0
	for _, e := range res.Trace {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func TestCacheDecayAndNegativeCaching(t *testing.T) {
	w := NewWorld(1)
	r := w.Resolver(1)
	r.Resolve("www.example.com.", dns.TypeA)
	w.Net.Advance(100 * time.Second)
	res := r.Resolve("www.example.com.", dns.TypeA)
	if res.Queries != 0 || res.Answer[0].TTL != 3500 {
		t.Fatalf("cached answer: %d queries, TTL %d", res.Queries, res.Answer[0].TTL)
	}
	if e := (resolver.Entry{Expires: Start}); e.TTLAt(Start.Add(time.Second)) != 0 || e.TTLAt(Start.Add(-90*time.Second)) != 90 {
		t.Fatal("TTL decay arithmetic")
	}
	if res := r.Resolve("nothing.example.com.", dns.TypeA); res.Rcode != dns.RcodeNXDomain || res.Queries == 0 {
		t.Fatal("first NXDOMAIN")
	}
	if res := r.Resolve("nothing.example.com.", dns.TypeA); res.Rcode != dns.RcodeNXDomain || res.Queries != 0 {
		t.Fatalf("negative cache: %d queries", res.Queries)
	}
	// RFC 2308: the negative TTL is the SOA minimum, 300 s here.
	w.Net.Advance(301 * time.Second)
	if res := r.Resolve("nothing.example.com.", dns.TypeA); res.Queries == 0 {
		t.Fatal("negative entry outlived the SOA minimum")
	}
}

func TestAggressiveNSEC(t *testing.T) {
	w := NewWorld(1)
	r := w.Resolver(1)
	r.Resolve("nothing.example.com.", dns.TypeA)
	synth := 0
	for _, l := range []string{"n", "no", "nothinf", "nothing0", "nz", "oops", "p", "q", "zz"} {
		q := dns.MustName(l + ".example.com.")
		res := r.Resolve(q, dns.TypeA)
		if count(res, "aggressive") > 0 {
			synth++
			if res.Rcode != dns.RcodeNXDomain || w.Zones["example.com."].Exists(q) {
				t.Fatalf("aggressive answer for %s is wrong", q)
			}
		}
	}
	if synth == 0 {
		t.Fatal("no NXDOMAIN was synthesised from cached NSEC")
	}
	t.Logf("%d of 9 lookups answered from cached NSEC", synth)
}

func TestServeStale(t *testing.T) {
	w := NewWorld(1)
	r := w.Resolver(1)
	r.Resolve("www.example.com.", dns.TypeA)
	w.Net.Advance(2 * time.Hour)
	for _, h := range w.Net.Hosts() {
		if strings.HasSuffix(h.Name, "example.com") {
			h.Down = true
		}
	}
	res := r.Resolve("www.example.com.", dns.TypeA)
	if !res.Stale || len(res.Answer) != 1 || res.Answer[0].TTL != 30 {
		t.Fatalf("stale: %+v", res)
	}
	r.Opt.ServeStale = false
	if res := r.Resolve("www.example.com.", dns.TypeA); res.Rcode != dns.RcodeServFail {
		t.Fatal("without serve-stale a dead zone must fail")
	}
}

func TestQNameMinimisation(t *testing.T) {
	for _, on := range []bool{true, false} {
		w := NewWorld(1)
		r := w.Resolver(1)
		r.Opt.QNameMinimisation, r.Opt.Randomise0x20 = on, false
		res := r.Resolve("deep.a.b.nsec3.org.", dns.TypeA)
		if len(res.Answer) != 1 {
			t.Fatalf("qmin=%v: %v", on, res.Reason)
		}
		for _, e := range res.Trace {
			if e.Kind == "query" && e.Zone == dns.Root && e.QType == dns.TypeA {
				if on && e.QName != "org." || !on && e.QName != "deep.a.b.nsec3.org." {
					t.Fatalf("qmin=%v: root was asked %s", on, e.QName)
				}
			}
		}
	}
}

func TestRTTSelectionAndLoss(t *testing.T) {
	w := NewWorld(1)
	r := w.Resolver(1)
	asked := map[string]int{}
	for i := 0; i < 30; i++ {
		q := dns.MustName("n" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".slow.org.")
		for _, e := range r.Resolve(q, dns.TypeA).Trace {
			if e.Kind == "query" && e.Zone == "slow.org." {
				asked[e.Server.String()]++
			}
		}
	}
	if asked["10.30.0.2"] < 3*asked["10.30.0.1"] {
		t.Fatalf("fast server not preferred: %v", asked)
	}
	// Half the packets to example.com's best server are lost; retries win.
	w.Net.Host(netip.MustParseAddr("10.10.0.1")).Loss = 0.5
	for i := 0; i < 10; i++ {
		res := r.Resolve(dns.MustName("h"+string(rune('a'+i))+".dyn.example.com."), dns.TypeA)
		if len(res.Answer) != 1 {
			t.Fatalf("lossy server: %s", res.Reason)
		}
	}
}

// FuzzResolver feeds arbitrary replies that pass the ID, port and question
// checks into a resolution: it must neither panic nor run away.
func FuzzResolver(f *testing.F) {
	f.Add([]byte{0x84, 0x00, 0, 1, 0, 0, 0, 0}, uint8(0))
	f.Add([]byte{0x80, 0x00, 0, 0, 0, 1, 0, 1, 0xC0, 12, 0, 2, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0, 12}, uint8(3))
	w := NewWorld(1)
	f.Fuzz(func(t *testing.T, body []byte, target uint8) {
		if len(body) < 8 || len(body) > 2000 {
			return
		}
		r := w.Resolver(uint64(target))
		r.Opt.RandomPorts = false
		hosts := []string{"10.0.0.1", "10.1.0.1", "10.10.0.1", "10.10.0.2"}
		victim := netip.MustParseAddr(hosts[int(target)%len(hosts)])
		w.Net.Forge = func(server netip.Addr, q []byte, _ time.Duration) []resolver.Datagram {
			if server != victim {
				return nil
			}
			var m dns.Msg
			if m.Unpack(q) != nil {
				return nil
			}
			qb, _ := m.Pack()
			end := 12 + int(m.Question[0].Name.WireLen()) + 4
			pkt := append([]byte{}, qb[:2]...)
			pkt = append(pkt, body[0], body[1])
			pkt = binary.BigEndian.AppendUint16(pkt, 1)
			pkt = append(pkt, body[2:8]...)
			pkt = append(pkt, qb[12:end]...)
			pkt = append(pkt, body[8:]...)
			return []resolver.Datagram{{Data: pkt, From: server, Port: resolver.FixedPort}}
		}
		defer func() { w.Net.Forge = nil }()
		res := r.Resolve("www.example.com.", dns.TypeA)
		if res.Queries > r.Opt.MaxQueries+10 {
			t.Fatalf("%d queries", res.Queries)
		}
	})
}

func BenchmarkResolveCold(b *testing.B) {
	w := NewWorld(1)
	for i := 0; i < b.N; i++ {
		r := w.Resolver(uint64(i))
		r.Resolve("www.example.com.", dns.TypeA)
	}
}

// BenchmarkResolveZipf replays a Zipf-distributed workload over 2000
// names through one warm resolver and reports the cache hit rate.
func BenchmarkResolveZipf(b *testing.B) {
	w := NewWorld(1)
	r := w.Resolver(1)
	z := rand.NewZipf(rand.New(rand.NewPCG(1, 1)), 1.1, 1, 1999)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := z.Uint64()
		r.Resolve(dns.MustName("h"+itoa(k)+".dyn.example.com."), dns.TypeA)
		w.Net.Advance(50 * time.Millisecond)
	}
	h, m := r.Cache.Stats()
	b.ReportMetric(float64(h)/float64(h+m), "hit-rate")
}

func itoa(k uint64) string {
	s := ""
	for {
		s = string(rune('0'+k%10)) + s
		k /= 10
		if k == 0 {
			return s
		}
	}
}

// Entries that expire at the same moment are evicted in key order, so a
// full cache holds the same entries on every run (the lab clock makes such
// ties common).
func TestCacheEvictionIgnoresMapOrder(t *testing.T) {
	var want []string
	for run := 0; run < 20; run++ {
		c := resolver.NewCache(3)
		for _, n := range []string{"f.test.", "b.test.", "e.test.", "a.test.", "d.test.", "c.test."} {
			c.Put(&resolver.Entry{Name: dns.Name(n), Type: dns.TypeA, Kind: "answer", Stored: Start, Expires: Start.Add(time.Minute), Trusted: 3})
		}
		var got []string
		for _, e := range c.Snapshot() {
			got = append(got, string(e.Name))
		}
		if run == 0 {
			want = got
			if strings.Join(got, " ") != "d.test. e.test. f.test." {
				t.Fatalf("kept %v", got)
			}
		} else if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("run %d kept %v, run 0 kept %v", run, got, want)
		}
	}
}
