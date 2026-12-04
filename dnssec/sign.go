package dnssec

import (
	"crypto/sha1"
	"errors"
	"slices"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// NSEC3Params selects NSEC3 instead of NSEC when signing.
type NSEC3Params struct {
	Iterations uint16
	Salt       []byte
	OptOut     bool
}

// SignOptions controls SignZone.
type SignOptions struct {
	// Keys sign the zone. Keys with the SEP flag sign the DNSKEY RRset;
	// the others sign everything else. If no key lacks SEP, the SEP keys
	// sign everything (a combined signing key).
	Keys []*Key
	// Publish adds DNSKEYs that are published but do not sign (the
	// pre-publish phase of a rollover).
	Publish []dns.RR
	// Inception and Expiration bound every signature.
	Inception, Expiration uint32
	// NSEC3, when non-nil, builds an NSEC3 chain instead of NSEC.
	NSEC3 *NSEC3Params
}

// HashName computes the RFC 5155 iterated SHA-1 hash of a name.
func HashName(name dns.Name, iterations uint16, salt []byte) []byte {
	b, _ := canonicalName(name)
	h := sha1.Sum(append(b, salt...))
	for i := 0; i < int(iterations); i++ {
		h = sha1.Sum(append(h[:], salt...))
	}
	return h[:]
}

// HashedOwner returns the NSEC3 owner name for name in zone.
func HashedOwner(name, zoneName dns.Name, iterations uint16, salt []byte) dns.Name {
	n, _ := zoneName.Prepend(dns.Base32Hex(HashName(name, iterations, salt)))
	return n
}

// SignZone returns a signed copy of z. Old DNSSEC records are dropped first.
func SignZone(z *zone.Zone, opt SignOptions) (*zone.Zone, error) {
	if len(opt.Keys) == 0 {
		return nil, errors.New("dnssec: no keys")
	}
	soaRR, ok := z.SOA()
	if !ok {
		return nil, errors.New("dnssec: zone has no SOA")
	}
	soa := soaRR.Data.(*dns.SOA)
	negTTL := min(soa.Minimum, soaRR.TTL)
	out := zone.New(z.Origin)
	for _, r := range z.Records() {
		switch r.Type {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeDNSKEY:
			continue
		}
		if err := out.Add(r); err != nil {
			return nil, err
		}
	}
	for _, k := range opt.Keys {
		out.MustAdd(k.RR)
	}
	out.MustAdd(opt.Publish...)
	var ksk, zsk []*Key
	for _, k := range opt.Keys {
		if k.IsKSK() {
			ksk = append(ksk, k)
		} else {
			zsk = append(zsk, k)
		}
	}
	if len(zsk) == 0 {
		zsk = ksk
	}
	if len(ksk) == 0 {
		ksk = zsk
	}
	if opt.NSEC3 != nil {
		p := opt.NSEC3
		out.MustAdd(dns.RR{Name: z.Origin, Type: dns.TypeNSEC3PARAM, Class: dns.ClassINET, TTL: 0,
			Data: &dns.NSEC3PARAM{HashAlg: 1, Iterations: p.Iterations, Salt: p.Salt}})
		addNSEC3(out, p, negTTL)
	} else {
		addNSEC(out, negTTL)
	}
	for _, name := range out.Names() {
		cut, below := out.Cut(name)
		if below && !cut.Equal(name) {
			continue // glue or occluded data is never signed
		}
		node := out.Node(name)
		for _, t := range node.Types() {
			if t == dns.TypeRRSIG || below && t != dns.TypeDS && t != dns.TypeNSEC {
				continue
			}
			signers := zsk
			if t == dns.TypeDNSKEY {
				signers = ksk
			}
			for _, k := range signers {
				sig, err := Sign(node.Sets[t], k, opt.Inception, opt.Expiration)
				if err != nil {
					return nil, err
				}
				out.MustAdd(sig)
			}
		}
	}
	return out, nil
}

func addNSEC(z *zone.Zone, ttl uint32) {
	var owners []dns.Name
	for _, n := range z.Names() {
		if cut, below := z.Cut(n); below && !cut.Equal(n) {
			continue
		}
		owners = append(owners, n)
	}
	for i, n := range owners {
		next := owners[(i+1)%len(owners)]
		types := []dns.Type{dns.TypeNSEC, dns.TypeRRSIG}
		node := z.Node(n)
		deleg := z.IsDelegation(n)
		for _, t := range node.Types() {
			if deleg && t != dns.TypeNS && t != dns.TypeDS {
				continue
			}
			types = append(types, t)
		}
		slices.Sort(types)
		z.MustAdd(dns.RR{Name: n, Type: dns.TypeNSEC, Class: dns.ClassINET, TTL: ttl, Data: &dns.NSEC{Next: next, Types: types}})
	}
}

type hashed struct {
	hash  []byte
	types []dns.Type
}

func addNSEC3(z *zone.Zone, p *NSEC3Params, ttl uint32) {
	// Collect authoritative names and the empty non-terminals above them.
	include := map[dns.Name]dns.Name{} // lower -> name
	var add func(n dns.Name)
	add = func(n dns.Name) {
		for a := n; a.IsSubdomainOf(z.Origin); a = a.Parent() {
			include[a.Lower()] = a
			if a.Equal(z.Origin) {
				break
			}
		}
	}
	for _, n := range z.Names() {
		if cut, below := z.Cut(n); below && !cut.Equal(n) {
			continue
		}
		if p.OptOut && z.IsDelegation(n) && len(z.RRset(n, dns.TypeDS)) == 0 {
			continue // insecure delegations are left out of an opt-out chain
		}
		add(n)
	}
	var hs []hashed
	for _, n := range include {
		h := hashed{hash: HashName(n, p.Iterations, p.Salt)}
		if node := z.Node(n); node != nil {
			deleg := z.IsDelegation(n)
			signed := !deleg || len(node.Sets[dns.TypeDS]) > 0
			for _, t := range node.Types() {
				if deleg && t != dns.TypeNS && t != dns.TypeDS {
					continue
				}
				h.types = append(h.types, t)
			}
			if signed {
				h.types = append(h.types, dns.TypeRRSIG)
			}
			slices.Sort(h.types)
		}
		hs = append(hs, h)
	}
	slices.SortFunc(hs, func(a, b hashed) int { return compareBytes(a.hash, b.hash) })
	var flags uint8
	if p.OptOut {
		flags = 1
	}
	for i, h := range hs {
		owner, _ := z.Origin.Prepend(dns.Base32Hex(h.hash))
		next := hs[(i+1)%len(hs)].hash
		z.MustAdd(dns.RR{Name: owner, Type: dns.TypeNSEC3, Class: dns.ClassINET, TTL: ttl,
			Data: &dns.NSEC3{HashAlg: 1, Flags: flags, Iterations: p.Iterations, Salt: p.Salt, NextHashed: next, Types: h.types}})
	}
}
