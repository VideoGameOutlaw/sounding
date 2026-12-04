package auth

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// naive decides existence by scanning every owner name, without the zone
// index, closest-encloser code or any NSEC logic: the independent oracle.
type naive struct{ owners []dns.Name }

func (n naive) exists(q dns.Name) bool {
	for _, o := range n.owners {
		if o.IsSubdomainOf(q) {
			return true
		}
	}
	return false
}

// truth returns whether q has data or is matched by a wildcard.
func (n naive) truth(q dns.Name) (exists, wildcard bool) {
	if n.exists(q) {
		return true, false
	}
	for a := q.Parent(); ; a = a.Parent() {
		if n.exists(a) {
			w, _ := a.Prepend("*")
			for _, o := range n.owners {
				if o.Equal(w) {
					return false, true
				}
			}
			return false, false
		}
	}
}

func randomZone(r *rand.Rand) (*zone.Zone, naive) {
	labels := []string{"a", "b", "c", "mail", "x", "*"}
	var b strings.Builder
	b.WriteString("@ SOA ns hm 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n")
	var nv naive
	nv.owners = []dns.Name{"example.", "ns.example."}
	for i := 0; i < 4+r.IntN(10); i++ {
		depth := 1 + r.IntN(3)
		var parts []string
		for d := 0; d < depth; d++ {
			l := labels[r.IntN(len(labels))]
			if l == "*" && d != 0 {
				l = "w"
			}
			parts = append(parts, l)
		}
		owner := strings.Join(parts, ".")
		t := []string{"A 192.0.2.7", "TXT \"t\"", "MX 10 ns.example."}[r.IntN(3)]
		fmt.Fprintf(&b, "%s %s\n", owner, t)
		nv.owners = append(nv.owners, dns.MustName(owner+".example."))
	}
	z, err := zone.Parse(b.String(), "example.", nil)
	if err != nil {
		panic(err)
	}
	return z, nv
}

func randomQuery(r *rand.Rand, nv naive) dns.Name {
	if r.IntN(2) == 0 {
		o := nv.owners[r.IntN(len(nv.owners))]
		if !o.IsWildcard() {
			return o
		}
	}
	ls := []string{"a", "b", "c", "q", "z", "mail"}
	q := dns.Name("example.")
	for d := 0; d < 1+r.IntN(4); d++ {
		q, _ = q.Prepend(ls[r.IntN(len(ls))])
	}
	return q
}

// TestValidatorAgainstOracle compares responses and validation with the
// brute-force oracle on generated zones, then forges denials from real
// signed NSEC/NSEC3 records and checks none is accepted for a false claim.
func TestValidatorAgainstOracle(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	zones := 40
	if testing.Short() {
		zones = 10
	}
	forgedSecure, forgedTried := 0, 0
	for zi := 0; zi < zones; zi++ {
		z, nv := randomZone(r)
		var p *dnssec.NSEC3Params
		if zi%2 == 1 {
			p = &dnssec.NSEC3Params{Iterations: uint16(r.IntN(3)), Salt: []byte{byte(zi)}}
		}
		ksk, _ := dnssec.GenerateKey("example.", dnssec.ED25519, true, 3600, make([]byte, 32))
		s, err := dnssec.SignZone(z, dnssec.SignOptions{Keys: []*Key{ksk}, Inception: testNow - 3600, Expiration: testNow + 86400, NSEC3: p})
		if err != nil {
			t.Fatal(err)
		}
		keys := s.RRset("example.", dns.TypeDNSKEY)
		var pool []dns.RR
		for _, rr := range s.Records() {
			if rr.Type == dns.TypeNSEC || rr.Type == dns.TypeNSEC3 || rr.Type == dns.TypeRRSIG && (rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeNSEC || rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeNSEC3) {
				pool = append(pool, rr)
			}
		}
		for qi := 0; qi < 30; qi++ {
			qn := randomQuery(r, nv)
			q := dns.NewQuery(1, qn, dns.TypeA)
			q.SetEDNS(4096, true)
			resp := Answer(s, q, Options{})
			exists, wild := nv.truth(qn)
			if want := !exists && !wild; (resp.Rcode == dns.RcodeNXDomain) != want {
				t.Fatalf("zone %d %s: rcode %s but oracle says exists=%v wildcard=%v\n%s", zi, qn, resp.Rcode, exists, wild, s)
			}
			if v := dnssec.ValidateResponse(resp, "example.", keys, testNow); v.Status != dnssec.Secure {
				t.Fatalf("zone %d %s: honest answer %s: %s\n%s", zi, qn, v.Status, v.Reason, resp)
			}
			// Forge: claim NXDOMAIN or NODATA with borrowed proofs.
			for f := 0; f < 6; f++ {
				m := *resp
				m.Answer = nil
				m.Ns = nil
				for _, rr := range resp.Ns {
					if rr.Type == dns.TypeSOA || rr.Type == dns.TypeRRSIG && rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeSOA {
						m.Ns = append(m.Ns, rr)
					}
				}
				if len(m.Ns) == 0 {
					soa := s.RRset("example.", dns.TypeSOA)
					m.Ns = append(soa, sigsOf(s, "example.", dns.TypeSOA)...)
				}
				nx := f%2 == 0
				if nx {
					m.Rcode = dns.RcodeNXDomain
				} else {
					m.Rcode = dns.RcodeSuccess
				}
				for k := 0; k < 2+r.IntN(5); k++ {
					rr := pool[r.IntN(len(pool))]
					m.Ns = append(m.Ns, rr)
					m.Ns = append(m.Ns, matching(pool, rr)...)
				}
				forgedTried++
				v := dnssec.ValidateResponse(&m, "example.", keys, testNow)
				if v.Status != dnssec.Secure {
					continue
				}
				forgedSecure++
				// Accepted: the claim must be true according to the oracle.
				claimNX := nx
				if claimNX && (exists || wild) {
					t.Fatalf("forged NXDOMAIN for existing %s (exists %v wild %v) accepted: %s\n%s\n%s", qn, exists, wild, v.Reason, &m, s)
				}
				if !claimNX && !exists && !wild {
					t.Fatalf("forged NODATA for missing %s accepted: %s", qn, v.Reason)
				}
				if !claimNX && exists && len(s.RRset(qn, dns.TypeA)) > 0 {
					t.Fatalf("forged NODATA hides real A of %s", qn)
				}
			}
		}
	}
	t.Logf("%d forged denials tried, %d validated (all true claims)", forgedTried, forgedSecure)
}

func sigsOf(z *zone.Zone, n dns.Name, t dns.Type) []dns.RR {
	var out []dns.RR
	for _, s := range z.RRset(n, dns.TypeRRSIG) {
		if s.Data.(*dns.RRSIG).TypeCovered == t {
			out = append(out, s)
		}
	}
	return out
}

// matching returns the records that pair with rr: its RRSIG or its data.
func matching(pool []dns.RR, rr dns.RR) []dns.RR {
	var out []dns.RR
	for _, x := range pool {
		if x.Name.Equal(rr.Name) && x.Type != rr.Type {
			out = append(out, x)
		}
	}
	return out
}
