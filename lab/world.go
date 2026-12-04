package lab

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
	"github.com/VideoGameOutlaw/sounding/resolver"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// Scenario is a prepared question with the outcome the lab is built to
// produce.
type Scenario struct {
	Title  string
	QName  dns.Name
	QType  dns.Type
	Expect string // "secure", "insecure", "bogus", "servfail"
	About  string
}

// World is the simulated internet.
type World struct {
	Net       *Network
	Roots     []netip.Addr
	Anchor    []dns.RR
	Zones     map[dns.Name]*zone.Zone
	Scenarios []Scenario
}

// Start is the virtual time every world begins at.
var Start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type zspec struct {
	origin  dns.Name
	body    string
	sign    string // "", "nsec", "nsec3", "optout"
	broken  string // "", "badsig", "expired", "wrongds"
	servers []string
}

// seedFor makes Ed25519 keys reproducible per zone and role.
func seedFor(z dns.Name, role string) []byte {
	s := sha256.Sum256([]byte("sounding:" + string(z) + ":" + role))
	return s[:]
}

// specs lists the zones, children before parents so DS records exist
// when a parent is signed.
var specs = []zspec{
	{"example.com.", `ns1 A 10.10.0.1
ns2 A 10.10.0.2
www A 192.0.2.80
www AAAA 2001:db8::80
mail A 192.0.2.25
@ MX 10 mail
alias CNAME www
*.dyn A 192.0.2.99
shop DNAME store.example.net.
@ TXT "v=spf1 mx -all"
_https._tcp SRV 1 1 443 www`, "nsec", "", []string{"ns1.example.com.", "ns2.example.com."}},
	{"nsec3.org.", `ns A 10.11.0.1
www A 198.51.100.10
deep.a.b A 198.51.100.11
*.wild TXT "matched a wildcard"`, "nsec3", "", []string{"ns.nsec3.org."}},
	{"plain.org.", `ns A 10.12.0.1
www A 198.51.100.20`, "", "", []string{"ns.plain.org."}},
	{"slow.org.", `ns1 A 10.30.0.1
ns2 A 10.30.0.2
www A 198.51.100.30`, "", "", []string{"ns1.slow.org.", "ns2.slow.org."}},
	{"example.net.", `ns A 10.13.0.1
www A 203.0.113.10
www.store A 203.0.113.20`, "", "", []string{"ns.example.net."}},
	{"gluebad.com.", `ns1 A 10.20.0.1
www A 192.0.2.150`, "", "", []string{"ns1.gluebad.com.", "ns.example.net."}},
	{"halflame.com.", `ns1 A 10.20.0.1
ns2 A 10.21.0.1
www A 192.0.2.160`, "", "", []string{"ns1.halflame.com.", "ns2.halflame.com."}},
	{"lame.com.", `ns A 10.20.0.1`, "", "", []string{"ns.lame.com."}},
	{"badsig.com.", `ns A 10.14.0.1
www A 192.0.2.170`, "nsec", "badsig", []string{"ns.badsig.com."}},
	{"expired.com.", `ns A 10.14.0.1
www A 192.0.2.171`, "nsec", "expired", []string{"ns.expired.com."}},
	{"wrongds.com.", `ns A 10.14.0.1
www A 192.0.2.172`, "nsec", "wrongds", []string{"ns.wrongds.com."}},
	{"com.", `a.nic A 10.1.0.1`, "nsec", "", []string{"a.nic.com."}},
	{"org.", `a.nic A 10.2.0.1`, "optout", "", []string{"a.nic.org."}},
	{"net.", `a.nic A 10.3.0.1`, "", "", []string{"a.nic.net."}},
	{".", `a.root. A 10.0.0.1
b.root. A 10.0.0.2`, "nsec", "", []string{"a.root.", "b.root."}},
}

// hosts: address, name, one-way latency, zones served.
var hostTable = []struct {
	addr, name string
	lat        time.Duration
	zones      []dns.Name
}{
	{"10.0.0.1", "a.root", 12 * time.Millisecond, []dns.Name{"."}},
	{"10.0.0.2", "b.root", 45 * time.Millisecond, []dns.Name{"."}},
	{"10.1.0.1", "a.nic.com", 20 * time.Millisecond, []dns.Name{"com."}},
	{"10.2.0.1", "a.nic.org", 25 * time.Millisecond, []dns.Name{"org."}},
	{"10.3.0.1", "a.nic.net", 25 * time.Millisecond, []dns.Name{"net."}},
	{"10.10.0.1", "ns1.example.com", 15 * time.Millisecond, []dns.Name{"example.com."}},
	{"10.10.0.2", "ns2.example.com", 60 * time.Millisecond, []dns.Name{"example.com."}},
	{"10.11.0.1", "ns.nsec3.org", 20 * time.Millisecond, []dns.Name{"nsec3.org."}},
	{"10.12.0.1", "ns.plain.org", 20 * time.Millisecond, []dns.Name{"plain.org."}},
	{"10.13.0.1", "ns.example.net", 30 * time.Millisecond, []dns.Name{"example.net.", "gluebad.com."}},
	{"10.14.0.1", "ns.broken", 20 * time.Millisecond, []dns.Name{"badsig.com.", "expired.com.", "wrongds.com."}},
	{"10.20.0.1", "lame-server", 20 * time.Millisecond, nil},
	{"10.21.0.1", "ns2.halflame.com", 20 * time.Millisecond, []dns.Name{"halflame.com."}},
	{"10.30.0.1", "ns1.slow.org", 180 * time.Millisecond, []dns.Name{"slow.org."}},
	{"10.30.0.2", "ns2.slow.org", 15 * time.Millisecond, []dns.Name{"slow.org."}},
}

// delegations: child -> parent, so parents get NS, glue and DS.
func parentOf(z dns.Name) dns.Name { return z.Parent() }

// NewWorld builds and signs every zone and starts the network.
func NewWorld(seed uint64) *World {
	w := &World{Net: NewNetwork(Start, seed), Zones: map[dns.Name]*zone.Zone{}}
	now := uint32(Start.Unix())
	extra := map[dns.Name][]string{} // records added to parents
	for _, sp := range specs {
		var b strings.Builder
		fmt.Fprintf(&b, "$ORIGIN %s\n$TTL 3600\n@ SOA %s hostmaster.%s %d 7200 3600 1209600 300\n", sp.origin, sp.servers[0], strings.TrimPrefix(string(sp.origin), "."), 2026120101)
		for _, s := range sp.servers {
			fmt.Fprintf(&b, "@ NS %s\n", s)
		}
		b.WriteString(sp.body + "\n")
		for _, x := range extra[sp.origin] {
			b.WriteString(x + "\n")
		}
		z, err := zone.Parse(b.String(), sp.origin, nil)
		if err != nil {
			panic(fmt.Sprintf("lab zone %s: %v", sp.origin, err))
		}
		if sp.sign != "" {
			ksk, _ := dnssec.GenerateKey(sp.origin, dnssec.ED25519, true, 3600, seedFor(sp.origin, "ksk"))
			zsk, _ := dnssec.GenerateKey(sp.origin, dnssec.ED25519, false, 3600, seedFor(sp.origin, "zsk"))
			opt := dnssec.SignOptions{Keys: []*dnssec.Key{ksk, zsk}, Inception: now - 86400, Expiration: now + 30*86400}
			switch sp.sign {
			case "nsec3":
				opt.NSEC3 = &dnssec.NSEC3Params{Iterations: 5, Salt: []byte{0xBE, 0xEF}}
			case "optout":
				opt.NSEC3 = &dnssec.NSEC3Params{OptOut: true}
			}
			if sp.broken == "expired" {
				opt.Inception, opt.Expiration = now-40*86400, now-10*86400
			}
			if z, err = dnssec.SignZone(z, opt); err != nil {
				panic(err)
			}
			dsKey := ksk.RR
			if sp.broken == "wrongds" {
				other, _ := dnssec.GenerateKey(sp.origin, dnssec.ED25519, true, 3600, seedFor(sp.origin, "other"))
				dsKey = other.RR
			}
			ds, _ := dnssec.MakeDS(dsKey, 2)
			if sp.origin == dns.Root {
				w.Anchor = []dns.RR{ds}
			} else {
				extra[parentOf(sp.origin)] = append(extra[parentOf(sp.origin)], ds.String())
			}
			if sp.broken == "badsig" {
				for _, s := range z.RRset("www."+sp.origin, dns.TypeRRSIG) {
					z.Delete(s)
					s.Data.(*dns.RRSIG).Signature[5] ^= 0xFF
					z.MustAdd(s)
				}
			}
		}
		if sp.origin != dns.Root {
			p := parentOf(sp.origin)
			for _, s := range sp.servers {
				extra[p] = append(extra[p], fmt.Sprintf("%s 3600 IN NS %s", sp.origin, s))
				if a := glue(sp, s); a != "" && dns.Name(s).IsSubdomainOf(sp.origin) {
					extra[p] = append(extra[p], fmt.Sprintf("%s 3600 IN A %s", s, a))
				}
			}
		}
		w.Zones[sp.origin] = z
	}
	for _, h := range hostTable {
		var zs []*zone.Zone
		for _, n := range h.zones {
			zs = append(zs, w.Zones[n])
		}
		a := netip.MustParseAddr(h.addr)
		w.Net.Add(&Host{Name: h.name, Addr: a, Server: auth.NewServer(zs...), Latency: h.lat})
	}
	w.Roots = []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	w.Scenarios = scenarios
	return w
}

// glue finds the address a zone gives its own name server.
func glue(sp zspec, ns string) string {
	rel := strings.TrimSuffix(strings.TrimSuffix(ns, string(sp.origin)), ".")
	for _, l := range strings.Split(sp.body, "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && f[1] == "A" && (f[0] == rel || f[0] == ns) {
			return f[2]
		}
	}
	return ""
}

// Resolver returns a validating resolver for this world.
func (w *World) Resolver(seed uint64) *resolver.Resolver {
	return resolver.New(w.Net, w.Roots, w.Anchor, seed)
}

var scenarios = []Scenario{
	{"Signed answer", "www.example.com.", dns.TypeA, "secure", "Root, com and example.com are signed; every link verifies."},
	{"CNAME chain", "alias.example.com.", dns.TypeA, "secure", "A signed CNAME leads to www."},
	{"Wildcard", "host.dyn.example.com.", dns.TypeA, "secure", "*.dyn expands; an NSEC proves host.dyn itself does not exist."},
	{"NXDOMAIN with NSEC", "nothing.example.com.", dns.TypeA, "secure", "Two NSEC records deny the name and the wildcard."},
	{"DNAME", "www.shop.example.com.", dns.TypeA, "insecure", "A signed DNAME rewrites into the unsigned example.net."},
	{"NSEC3 answer", "www.nsec3.org.", dns.TypeA, "secure", "org uses NSEC3 opt-out; nsec3.org has a DS."},
	{"NSEC3 NXDOMAIN", "missing.nsec3.org.", dns.TypeTXT, "secure", "Closest encloser proof: three NSEC3 records."},
	{"Opt-out insecure", "www.plain.org.", dns.TypeA, "insecure", "plain.org sits in an opt-out span: provably unsigned."},
	{"Unsigned TLD", "www.example.net.", dns.TypeA, "insecure", "The root proves net has no DS."},
	{"Broken signature", "www.badsig.com.", dns.TypeA, "bogus", "The RRSIG over www was altered."},
	{"Expired signatures", "www.expired.com.", dns.TypeA, "bogus", "Every signature expired ten days ago."},
	{"DS mismatch", "www.wrongds.com.", dns.TypeA, "bogus", "com publishes a DS for a key the zone does not use."},
	{"Lame delegation", "www.lame.com.", dns.TypeA, "servfail", "The only name server refuses the zone."},
	{"Half lame", "www.halflame.com.", dns.TypeA, "insecure", "One of two servers is lame; the other answers."},
	{"Glue mismatch", "www.gluebad.com.", dns.TypeA, "insecure", "Glue points at the wrong host; the out-of-zone server works."},
	{"Slow server", "www.slow.org.", dns.TypeA, "insecure", "Two servers, 180 ms and 15 ms; smoothed RTT learns."},
}
