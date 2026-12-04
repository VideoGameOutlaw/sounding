package lab

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/resolver"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// Defences selects the resolver's spoofing defences for an attack run.
type Defences struct {
	RandomPorts, Case0x20 bool
}

func (d Defences) String() string {
	var p []string
	p = append(p, "random IDs")
	if d.RandomPorts {
		p = append(p, "random ports")
	}
	if d.Case0x20 {
		p = append(p, "0x20 case")
	}
	return strings.Join(p, " + ")
}

// AttackResult is the measured outcome of a poisoning campaign.
type AttackResult struct {
	Defences Defences
	Races    int
	Won      int     // races where the forged address reached the answer
	Forged   int     // forged datagrams sent
	Rejected int     // forged datagrams the resolver rejected
	Theory   float64 // expected wins per race from the search space
}

// Rate is the measured fraction of races won.
func (a AttackResult) Rate() float64 { return float64(a.Won) / float64(a.Races) }

func (a AttackResult) String() string {
	return fmt.Sprintf("%-38s races %5d  won %4d (%.3f%%)  expected %.3g per race", a.Defences, a.Races, a.Won, 100*a.Rate(), a.Theory)
}

// Evil is the address the attacker wants cached.
var Evil = netip.MustParseAddr("6.6.6.6")

const victimZone = `$ORIGIN bank.com.
@ SOA ns hostmaster 1 3600 600 86400 300
@ NS ns
ns A 10.40.0.1
www A 192.0.2.200
`

// Kaminsky runs a Kaminsky-style campaign: each race the attacker makes
// the resolver look up a fresh random name under bank.com (so the cache
// never protects it) and fires `guesses` forged answers at it before the
// real server's reply arrives. The attacker is off-path: it knows the
// name it triggered, but not the query ID, source port or letter case.
func Kaminsky(def Defences, races, guesses int, seed uint64) AttackResult {
	nw := NewNetwork(Start, seed)
	root, _ := zone.Parse("$ORIGIN .\n@ SOA a.root. h. 1 1 1 1 300\n@ NS a.root.\na.root. A 10.0.0.1\ncom. NS a.nic.com.\na.nic.com. A 10.1.0.1\n", ".", nil)
	com, _ := zone.Parse("$ORIGIN com.\n@ SOA a.nic h 1 1 1 1 300\n@ NS a.nic\na.nic A 10.1.0.1\nbank NS ns.bank\nns.bank A 10.40.0.1\n", "com.", nil)
	bank, _ := zone.Parse(victimZone, "bank.com.", nil)
	nw.Add(&Host{Name: "a.root", Addr: netip.MustParseAddr("10.0.0.1"), Server: auth.NewServer(root), Latency: 10 * time.Millisecond})
	nw.Add(&Host{Name: "a.nic.com", Addr: netip.MustParseAddr("10.1.0.1"), Server: auth.NewServer(com), Latency: 10 * time.Millisecond})
	nw.Add(&Host{Name: "ns.bank.com", Addr: netip.MustParseAddr("10.40.0.1"), Server: auth.NewServer(bank), Latency: 40 * time.Millisecond})
	r := resolver.New(nw, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, seed+1)
	r.Opt.Validate = false
	r.Opt.QNameMinimisation = false
	r.Opt.RandomPorts, r.Opt.Randomise0x20 = def.RandomPorts, def.Case0x20
	atk := rand.New(rand.NewPCG(seed+2, 77))
	res := AttackResult{Defences: def, Races: races}
	bankNS := netip.MustParseAddr("10.40.0.1")
	nw.Forge = func(server netip.Addr, query []byte, window time.Duration) []resolver.Datagram {
		if server != bankNS {
			return nil
		}
		var q dns.Msg
		if q.Unpack(query) != nil {
			return nil
		}
		// Off-path: the attacker knows which name it triggered, in the
		// case it typed, and nothing else about the query.
		name := q.Question[0].Name.Lower()
		out := make([]resolver.Datagram, 0, guesses)
		for i := 0; i < guesses; i++ {
			id := uint16(atk.Uint32())
			port := uint16(resolver.FixedPort)
			if def.RandomPorts {
				port = uint16(1024 + atk.IntN(65536-1024))
			}
			f := &dns.Msg{Header: dns.Header{ID: id, Response: true, Authoritative: true},
				Question: []dns.Question{{Name: name, Type: dns.TypeA, Class: dns.ClassINET}},
				Answer:   []dns.RR{{Name: name, Type: dns.TypeA, Class: dns.ClassINET, TTL: 86400, Data: &dns.A{Addr: Evil}}}}
			b, _ := f.Pack()
			out = append(out, resolver.Datagram{Data: b, From: server, Port: port})
		}
		res.Forged += guesses
		return out
	}
	for i := 0; i < races; i++ {
		name := dns.MustName(fmt.Sprintf("rnd%d.bank.com.", i))
		out := r.Resolve(name, dns.TypeA)
		for _, a := range out.Answer {
			if d, ok := a.Data.(*dns.A); ok && d.Addr == Evil {
				res.Won++
			}
		}
	}
	res.Rejected = r.Spoofed
	space := 65536.0
	if def.RandomPorts {
		space *= 65536 - 1024
	}
	if def.Case0x20 {
		space *= math.Pow(2, float64(len("rndbankcom"))) // letters in a typical name
	}
	res.Theory = float64(guesses) / space
	return res
}
