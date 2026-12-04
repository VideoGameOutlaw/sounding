package auth

import (
	"slices"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// nsecFor returns the NSEC that matches or covers name: the one at the
// greatest owner not after name in canonical order.
func (b *builder) nsecFor(name dns.Name) []dns.RR {
	var best dns.Name
	for _, n := range b.z.Names() {
		if len(b.z.RRset(n, dns.TypeNSEC)) == 0 {
			continue
		}
		if dns.Compare(n, name) <= 0 {
			best = n
		} else if best == "" {
			continue
		} else {
			break
		}
	}
	if best == "" { // wraps: the last NSEC covers names before the first
		ns := b.z.Names()
		for i := len(ns) - 1; i >= 0; i-- {
			if len(b.z.RRset(ns[i], dns.TypeNSEC)) > 0 {
				best = ns[i]
				break
			}
		}
	}
	rs := b.z.RRset(best, dns.TypeNSEC)
	return append(rs, b.sigs(best, dns.TypeNSEC)...)
}

func (b *builder) nsec3Param() (iter uint16, salt []byte, ok bool) {
	p := b.z.RRset(b.z.Origin, dns.TypeNSEC3PARAM)
	if len(p) == 0 {
		return 0, nil, false
	}
	d := p[0].Data.(*dns.NSEC3PARAM)
	return d.Iterations, d.Salt, true
}

// nsec3For returns the NSEC3 matching name if one exists, else the one
// covering its hash.
func (b *builder) nsec3For(name dns.Name, wantMatch bool) ([]dns.RR, bool) {
	iter, salt, _ := b.nsec3Param()
	h := dns.Base32Hex(dnssec.HashName(name, iter, salt))
	owner, _ := b.z.Origin.Prepend(h)
	if m := b.z.RRset(owner, dns.TypeNSEC3); len(m) > 0 {
		return append(m, b.sigs(owner, dns.TypeNSEC3)...), true
	}
	if wantMatch {
		return nil, false
	}
	var owners []string
	for _, n := range b.z.Names() {
		if len(b.z.RRset(n, dns.TypeNSEC3)) > 0 {
			owners = append(owners, n.Labels()[0])
		}
	}
	slices.Sort(owners) // base32hex keeps the order of the hashes
	pick := owners[len(owners)-1]
	for _, o := range owners {
		if o < h {
			pick = o
		}
	}
	on, _ := b.z.Origin.Prepend(pick)
	return append(b.z.RRset(on, dns.TypeNSEC3), b.sigs(on, dns.TypeNSEC3)...), false
}

func (b *builder) useNSEC3() bool {
	_, _, ok := b.nsec3Param()
	return ok
}

// ceProof adds the RFC 5155 closest encloser proof: a matching NSEC3 for
// the closest encloser and a covering one for the next closer name.
func (b *builder) ceProof(qname dns.Name) dns.Name {
	ol := b.z.Origin.LabelCount()
	for k := qname.LabelCount() - 1; k >= ol; k-- {
		cand := qname.Suffix(k)
		if m, ok := b.nsec3For(cand, true); ok {
			b.resp.Ns = append(b.resp.Ns, m...)
			c, _ := b.nsec3For(qname.Suffix(k+1), false)
			b.resp.Ns = append(b.resp.Ns, c...)
			return cand
		}
	}
	return b.z.Origin
}

func (b *builder) proveNX(qname, ce dns.Name) {
	wc, _ := ce.Prepend("*")
	if b.useNSEC3() {
		ce = b.ceProof(qname)
		wc, _ = ce.Prepend("*")
		c, _ := b.nsec3For(wc, false)
		b.resp.Ns = append(b.resp.Ns, c...)
		return
	}
	b.resp.Ns = append(b.resp.Ns, b.nsecFor(qname)...)
	b.resp.Ns = append(b.resp.Ns, b.nsecFor(wc)...)
}

func (b *builder) proveNODATA(qname dns.Name, qtype dns.Type, owner dns.Name, wild bool) {
	if b.useNSEC3() {
		if wild {
			ce := b.ceProof(qname)
			wc, _ := ce.Prepend("*")
			m, _ := b.nsec3For(wc, true)
			b.resp.Ns = append(b.resp.Ns, m...)
			return
		}
		if m, ok := b.nsec3For(qname, true); ok {
			b.resp.Ns = append(b.resp.Ns, m...)
			return
		}
		b.ceProof(qname) // DS query under opt-out
		return
	}
	if wild {
		b.resp.Ns = append(b.resp.Ns, b.nsecFor(qname)...)
		b.resp.Ns = append(b.resp.Ns, b.nsecFor(owner)...)
		return
	}
	b.resp.Ns = append(b.resp.Ns, b.nsecFor(qname)...)
}

func (b *builder) proveWildcard(qname, owner dns.Name) {
	if b.useNSEC3() {
		nc := qname.Suffix(owner.LabelCount())
		c, _ := b.nsec3For(nc, false)
		b.resp.Ns = append(b.resp.Ns, c...)
		return
	}
	b.resp.Ns = append(b.resp.Ns, b.nsecFor(qname)...)
}

// proveNoDS shows a delegation is unsigned.
func (b *builder) proveNoDS(cut dns.Name) {
	if b.useNSEC3() {
		if m, ok := b.nsec3For(cut, true); ok {
			b.resp.Ns = append(b.resp.Ns, m...)
			return
		}
		b.ceProof(cut)
		return
	}
	b.resp.Ns = append(b.resp.Ns, b.nsecFor(cut)...)
}
