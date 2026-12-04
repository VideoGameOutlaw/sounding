// Package auth answers queries from zone data the way an authoritative
// server must: RFC 1034 section 4.3.2 lookup, wildcards (RFC 4592), DNAME
// (RFC 6672), referrals with glue, NXDOMAIN versus NODATA, and the DNSSEC
// records of RFC 4035 section 3.1 when the client sets DO.
package auth

import (
	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// Options tune how answers are built.
type Options struct {
	// Full adds the zone's NS RRset to positive answers and target
	// addresses to the additional section. The default is minimal
	// responses: only what the RFCs require.
	Full bool
}

const maxChase = 8

// Answer builds the response to the first question of req from z. The
// caller has already checked that the question lies inside z.
func Answer(z *zone.Zone, req *dns.Msg, opt Options) *dns.Msg {
	resp := req.Reply()
	resp.Authoritative = true
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormErr
		resp.Authoritative = false
		return resp
	}
	q := req.Question[0]
	do := req.DO()
	if req.OPT() != nil {
		resp.SetEDNS(1232, do)
	}
	b := &builder{z: z, resp: resp, do: do && isSigned(z), opt: opt}
	b.lookup(q.Name, q.Type, 0)
	b.dedupe()
	return resp
}

type builder struct {
	z    *zone.Zone
	resp *dns.Msg
	do   bool
	opt  Options
}

func isSigned(z *zone.Zone) bool { return len(z.RRset(z.Origin, dns.TypeDNSKEY)) > 0 }

func (b *builder) sigs(name dns.Name, t dns.Type) []dns.RR {
	if !b.do {
		return nil
	}
	var out []dns.RR
	for _, s := range b.z.RRset(name, dns.TypeRRSIG) {
		if s.Data.(*dns.RRSIG).TypeCovered == t {
			out = append(out, s)
		}
	}
	return out
}

func (b *builder) addAnswer(rs []dns.RR) {
	if len(rs) == 0 {
		return
	}
	b.resp.Answer = append(b.resp.Answer, rs...)
	b.resp.Answer = append(b.resp.Answer, b.sigs(rs[0].Name, rs[0].Type)...)
}

func (b *builder) addNs(rs []dns.RR) {
	if len(rs) == 0 {
		return
	}
	b.resp.Ns = append(b.resp.Ns, rs...)
	b.resp.Ns = append(b.resp.Ns, b.sigs(rs[0].Name, rs[0].Type)...)
}

func (b *builder) addSOA() {
	soa := b.z.RRset(b.z.Origin, dns.TypeSOA)
	for i := range soa {
		// RFC 2308 section 3: the negative TTL is min(SOA TTL, MINIMUM).
		soa[i].TTL = min(soa[i].TTL, soa[i].Data.(*dns.SOA).Minimum)
	}
	b.addNs(soa)
}

func (b *builder) lookup(qname dns.Name, qtype dns.Type, depth int) {
	z := b.z
	if depth > maxChase || !qname.IsSubdomainOf(z.Origin) {
		return // the resolver follows chains that leave the zone
	}
	// Walk down from the apex looking for delegations and DNAMEs.
	ol, ql := z.Origin.LabelCount(), qname.LabelCount()
	for k := ol + 1; k <= ql; k++ {
		a := qname.Suffix(k)
		if z.IsDelegation(a) && !(k == ql && qtype == dns.TypeDS) {
			b.referral(a)
			return
		}
		if k < ql {
			if dn := z.RRset(a, dns.TypeDNAME); len(dn) > 0 {
				b.dname(qname, qtype, a, dn, depth)
				return
			}
		}
	}
	if node := z.Node(qname); node != nil {
		b.fromNode(qname, qname, node, qtype, depth, false)
		return
	}
	if z.Exists(qname) {
		b.nodata(qname, qtype, "", false) // empty non-terminal
		return
	}
	ce := closestEncloser(z, qname)
	wc, _ := ce.Prepend("*")
	if node := z.Node(wc); node != nil {
		b.fromNode(qname, wc, node, qtype, depth, true)
		return
	}
	b.resp.Rcode = dns.RcodeNXDomain // RFC 6604: the code describes the last name in a chain
	b.addSOA()
	if b.do {
		b.proveNX(qname, ce)
	}
}

func closestEncloser(z *zone.Zone, qname dns.Name) dns.Name {
	for a := qname.Parent(); ; a = a.Parent() {
		if z.Exists(a) || a.Equal(z.Origin) || a == dns.Root {
			return a
		}
	}
}

// fromNode answers from the node at owner, which is qname itself or the
// wildcard that matched it.
func (b *builder) fromNode(qname, owner dns.Name, node *zone.Node, qtype dns.Type, depth int, wild bool) {
	synth := func(rs []dns.RR) []dns.RR {
		out := make([]dns.RR, len(rs))
		for i, r := range rs {
			r.Name = qname
			out[i] = r
		}
		return out
	}
	emit := func(t dns.Type) {
		rs := node.Sets[t]
		b.resp.Answer = append(b.resp.Answer, synth(rs)...)
		b.resp.Answer = append(b.resp.Answer, synth(b.sigs(owner, t))...)
	}
	if wild && b.do {
		defer b.proveWildcard(qname, owner)
	}
	if qtype == dns.TypeANY {
		for _, t := range node.Types() {
			if t != dns.TypeRRSIG {
				emit(t)
			}
		}
		return
	}
	if len(node.Sets[qtype]) > 0 {
		emit(qtype)
		b.additional(node.Sets[qtype])
		if b.opt.Full {
			b.addNs(b.z.RRset(b.z.Origin, dns.TypeNS))
		}
		return
	}
	if cn := node.Sets[dns.TypeCNAME]; len(cn) > 0 {
		emit(dns.TypeCNAME)
		b.lookup(cn[0].Data.(*dns.CNAME).Target, qtype, depth+1)
		return
	}
	b.nodata(qname, qtype, owner, wild)
}

func (b *builder) nodata(qname dns.Name, qtype dns.Type, owner dns.Name, wild bool) {
	b.addSOA()
	if b.do {
		b.proveNODATA(qname, qtype, owner, wild)
	}
}

// referral points the client at the child zone's servers.
func (b *builder) referral(cut dns.Name) {
	b.resp.Authoritative = false
	b.resp.Ns = append(b.resp.Ns, b.z.RRset(cut, dns.TypeNS)...)
	if b.do {
		if ds := b.z.RRset(cut, dns.TypeDS); len(ds) > 0 {
			b.addNs(ds)
		} else {
			b.proveNoDS(cut)
		}
	}
	// Glue: addresses for name servers inside the delegated zone.
	for _, ns := range b.z.RRset(cut, dns.TypeNS) {
		h := ns.Data.(*dns.NS).Host
		if h.IsSubdomainOf(b.z.Origin) {
			b.resp.Extra = append(b.resp.Extra, b.z.RRset(h, dns.TypeA)...)
			b.resp.Extra = append(b.resp.Extra, b.z.RRset(h, dns.TypeAAAA)...)
		}
	}
}

// dname synthesises a CNAME for a name below a DNAME owner (RFC 6672
// section 3) and continues with the new name if it is in this zone.
func (b *builder) dname(qname dns.Name, qtype dns.Type, owner dns.Name, dn []dns.RR, depth int) {
	b.addAnswer(dn)
	target := dn[0].Data.(*dns.DNAME).Target
	ql, ol := qname.Labels(), owner.LabelCount()
	newName, err := dns.FromLabels(append(append([]string{}, ql[:len(ql)-ol]...), target.Labels()...))
	if err != nil {
		b.resp.Rcode = dns.RcodeYXDomain
		return
	}
	b.resp.Answer = append(b.resp.Answer, dns.RR{Name: qname, Type: dns.TypeCNAME, Class: dns.ClassINET, TTL: dn[0].TTL, Data: &dns.CNAME{Target: newName}})
	b.lookup(newName, qtype, depth+1)
}

func (b *builder) additional(rs []dns.RR) {
	if !b.opt.Full {
		return
	}
	for _, r := range rs {
		var h dns.Name
		switch d := r.Data.(type) {
		case *dns.MX:
			h = d.Host
		case *dns.NS:
			h = d.Host
		case *dns.SRV:
			h = d.Target
		default:
			continue
		}
		b.resp.Extra = append(b.resp.Extra, b.z.RRset(h, dns.TypeA)...)
		b.resp.Extra = append(b.resp.Extra, b.z.RRset(h, dns.TypeAAAA)...)
	}
}

// dedupe removes repeated records, which proofs can produce when one
// NSEC both covers the name and the wildcard.
func (b *builder) dedupe() {
	for _, sec := range []*[]dns.RR{&b.resp.Answer, &b.resp.Ns, &b.resp.Extra} {
		seen := map[string]bool{}
		out := (*sec)[:0]
		for _, r := range *sec {
			k := r.String()
			if !seen[k] {
				seen[k] = true
				out = append(out, r)
			}
		}
		*sec = out
	}
}
