package resolver

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// FixedPort is the source port used when RandomPorts is off.
const FixedPort = 53000

// order sorts a zone's usable servers by smoothed RTT. Servers never
// tried get a small random estimate so each is explored early.
func (r *Resolver) order(z *zoneInfo) []netip.Addr {
	var out []netip.Addr
	for _, s := range z.servers {
		if !z.lame[s] {
			out = append(out, s)
		}
		if _, ok := r.srtt[s]; !ok {
			r.srtt[s] = time.Duration(r.Rand.IntN(5000)) * time.Microsecond
		}
	}
	slices.SortStableFunc(out, func(a, b netip.Addr) int { return int(r.srtt[a] - r.srtt[b]) })
	return out
}

func (r *Resolver) newID() uint16 {
	if r.Opt.RandomIDs {
		return uint16(r.Rand.Uint32())
	}
	r.nextID++
	return r.nextID
}

func (r *Resolver) port() uint16 {
	if r.Opt.RandomPorts {
		return uint16(1024 + r.Rand.IntN(65536-1024))
	}
	return FixedPort
}

// mix0x20 randomises the case of each letter (draft-vixie-dnsext-dns0x20).
func (r *Resolver) mix0x20(n dns.Name) dns.Name {
	if !r.Opt.Randomise0x20 {
		return n
	}
	b := []byte(n)
	for i, ch := range b {
		if ch|0x20 >= 'a' && ch|0x20 <= 'z' && r.Rand.IntN(2) == 0 {
			b[i] = ch ^ 0x20
		}
	}
	return dns.Name(b)
}

// query asks the zone's servers, best first, and returns the first
// acceptable response. Datagrams with the wrong port, ID or question
// (including its exact letter case) are counted as spoofs and ignored.
func (r *Resolver) query(c *run, z *zoneInfo, name dns.Name, qtype dns.Type) (*dns.Msg, error) {
	servers := r.order(z)
	if len(servers) == 0 {
		return nil, errors.New("no usable servers for " + string(z.name))
	}
	for attempt := 0; attempt < 3 && attempt < len(servers)+1; attempt++ {
		s := servers[attempt%len(servers)]
		if z.lame[s] {
			continue
		}
		id, port, qn := r.newID(), r.port(), r.mix0x20(name)
		m := dns.NewQuery(id, qn, qtype)
		m.SetEDNS(1232, r.Opt.Validate)
		wire, err := m.Pack()
		if err != nil {
			return nil, err
		}
		c.queries++
		r.event(c, Event{Kind: "query", Zone: z.name, Server: s, QName: qn, QType: qtype, Wire: wire,
			Note: fmt.Sprintf("id %d, port %d", id, port)})
		resp, rtt, err := r.exchange(c, s, port, wire, m)
		if err != nil {
			r.srtt[s] = min(r.srtt[s]*2+200*time.Millisecond, 10*time.Second)
			r.event(c, Event{Kind: "timeout", Zone: z.name, Server: s, QName: qn, QType: qtype, Note: err.Error()})
			continue
		}
		r.srtt[s] = (r.srtt[s]*7 + rtt*3) / 10
		if resp.Truncated {
			r.event(c, Event{Kind: "note", Zone: z.name, Server: s, Note: "truncated; retrying over TCP"})
			resp, rtt, err = r.exchange(c, s, 0, wire, m)
			if err != nil {
				continue
			}
		}
		b, _ := resp.Pack()
		switch {
		case resp.Rcode == dns.RcodeRefused || resp.Rcode == dns.RcodeServFail || resp.Rcode == dns.RcodeNotAuth:
			z.lame[s] = true
			r.event(c, Event{Kind: "lame", Zone: z.name, Server: s, QName: qn, QType: qtype, RTT: rtt, Wire: b, Note: "server answered " + resp.Rcode.String() + ": lame for " + string(z.name)})
			continue
		case !resp.Authoritative && !hasNS(resp.Ns):
			z.lame[s] = true
			r.event(c, Event{Kind: "lame", Zone: z.name, Server: s, QName: qn, QType: qtype, RTT: rtt, Wire: b, Note: "neither an answer nor a referral: lame"})
			continue
		}
		r.event(c, Event{Kind: "answer", Zone: z.name, Server: s, QName: qn, QType: qtype, RTT: rtt, Wire: b,
			Note: fmt.Sprintf("%s, %d answer, %d authority", resp.Rcode, len(resp.Answer), len(resp.Ns))})
		return resp, nil
	}
	return nil, errors.New("no server for " + string(z.name) + " gave a usable answer")
}

func hasNS(rs []dns.RR) bool {
	for _, r := range rs {
		if r.Type == dns.TypeNS || r.Type == dns.TypeSOA {
			return true
		}
	}
	return false
}

// exchange sends one query (port 0 = TCP) and picks the genuine reply.
func (r *Resolver) exchange(c *run, s netip.Addr, port uint16, wire []byte, q *dns.Msg) (*dns.Msg, time.Duration, error) {
	tcp := port == 0
	dgrams, rtt, err := r.Net.Exchange(port, s, wire, tcp)
	if err != nil {
		return nil, rtt, err
	}
	for _, d := range dgrams {
		var m dns.Msg
		if m.Unpack(d.Data) != nil {
			continue
		}
		ok := d.From == s && (tcp || d.Port == port) && m.ID == q.ID && m.Response && len(m.Question) == 1 &&
			string(m.Question[0].Name) == string(q.Question[0].Name) && m.Question[0].Type == q.Question[0].Type
		if !ok {
			r.Spoofed++
			r.event(c, Event{Kind: "spoof", Server: s, Note: fmt.Sprintf("rejected datagram id %d port %d", m.ID, d.Port)})
			continue
		}
		return &m, rtt, nil
	}
	return nil, rtt, ErrTimeout
}

// final turns an authoritative response into a result: validation,
// bailiwick filtering, CNAME chains, caching.
func (r *Resolver) final(c *run, z *zoneInfo, resp *dns.Msg, qname dns.Name, qtype dns.Type, asked dns.Name, depth int) Result {
	now := r.Net.Now()
	status, reason := z.status, z.reason
	if z.status == dnssec.Secure {
		v := dnssec.ValidateResponse(resp, z.name, z.keys, uint32(now.Unix()))
		r.event(c, Event{Kind: "validate", Zone: z.name, QName: asked, Note: v.Status.String() + ": " + v.Reason})
		if v.Status == dnssec.Bogus {
			ede := dns.EDEDNSSECBogus
			if strings.Contains(v.Reason, dnssec.ErrExpired.Error()) {
				ede = dns.EDESignatureExpired
			}
			return servfail(v.Reason, ede, dnssec.Bogus)
		}
		status, reason = v.Status, v.Reason
	}
	var ans []dns.RR
	for _, rr := range resp.Answer {
		if r.Opt.Bailiwick && !rr.Name.IsSubdomainOf(z.name) {
			r.event(c, Event{Kind: "note", Zone: z.name, Note: "dropped out-of-bailiwick answer " + rr.String()})
			continue
		}
		ans = append(ans, rr)
	}
	soaTTL := uint32(0)
	for _, rr := range resp.Ns {
		if s, ok := rr.Data.(*dns.SOA); ok && rr.Name.Equal(z.name) {
			soaTTL = min(rr.TTL, s.Minimum)
		}
	}
	put := func(e *Entry) {
		e.Status, e.Stored, e.Trusted = status, now, 3
		ttl := soaTTL
		if e.Kind == KindPositive {
			ttl = e.RRs[0].TTL
		}
		e.Expires = now.Add(time.Duration(ttl) * time.Second)
		r.Cache.Put(e)
	}
	if status == dnssec.Secure && (resp.Rcode == dns.RcodeNXDomain || len(ans) == 0) {
		var proofs []dns.RR
		for _, rr := range resp.Ns {
			if rr.Type == dns.TypeNSEC {
				proofs = append(proofs, rr)
			}
		}
		r.Cache.PutNSEC(z.name, proofs, now)
	}
	if !asked.Equal(qname) { // NXDOMAIN for an ancestor (RFC 8020)
		put(&Entry{Name: asked, Type: dns.TypeNone, Kind: KindNXDomain, RRs: resp.Ns})
		return Result{Rcode: dns.RcodeNXDomain, Status: status, Reason: reason, EDE: -1}
	}
	var out []dns.RR
	cur := qname
	for {
		var set, cn []dns.RR
		for _, rr := range ans {
			if !rr.Name.Equal(cur) {
				if rr.Type == dns.TypeDNAME && cur.IsSubdomainOf(rr.Name) {
					out = append(out, rr)
				}
				continue
			}
			switch {
			case rr.Type == qtype || qtype == dns.TypeANY && rr.Type != dns.TypeRRSIG:
				set = append(set, rr)
			case rr.Type == dns.TypeCNAME:
				cn = append(cn, rr)
			}
		}
		if len(set) > 0 {
			put(&Entry{Name: cur, Type: qtype, Kind: KindPositive, RRs: set})
			return Result{Answer: append(out, set...), Status: status, Reason: reason, EDE: -1}
		}
		if len(cn) == 0 {
			break
		}
		put(&Entry{Name: cur, Type: dns.TypeCNAME, Kind: KindPositive, RRs: cn[:1]})
		out = append(out, cn[0])
		next := cn[0].Data.(*dns.CNAME).Target
		c.cnames++
		if c.cnames > r.Opt.MaxCNAME || c.seen[string(next.Lower())] {
			r.event(c, Event{Kind: "note", QName: next, Note: "CNAME chain too long or looping"})
			return Result{Rcode: dns.RcodeServFail, Answer: out, Status: status, Reason: "CNAME loop or chain too long", EDE: dns.EDEOther}
		}
		c.seen[string(cur.Lower())] = true
		cur = next
	}
	if !cur.Equal(qname) && (!cur.IsSubdomainOf(z.name) || resp.Rcode == dns.RcodeSuccess && soaTTL == 0) {
		// The chain left this server's data: resolve the target afresh.
		sub := r.resolve(c, cur, qtype, depth+1)
		sub.Answer = append(out, sub.Answer...)
		if status == dnssec.Insecure && sub.Status == dnssec.Secure {
			sub.Status = dnssec.Insecure
		}
		return sub
	}
	if resp.Rcode == dns.RcodeNXDomain {
		put(&Entry{Name: cur, Type: dns.TypeNone, Kind: KindNXDomain, RRs: resp.Ns})
		return Result{Rcode: dns.RcodeNXDomain, Answer: out, Status: status, Reason: reason, EDE: -1}
	}
	put(&Entry{Name: cur, Type: qtype, Kind: KindNoData, RRs: resp.Ns})
	return Result{Answer: out, Status: status, Reason: reason, EDE: -1}
}

// follow continues from a cached CNAME.
func (r *Resolver) follow(c *run, cn []dns.RR, qtype dns.Type, status dnssec.Status, depth int) Result {
	c.cnames++
	t := cn[0].Data.(*dns.CNAME).Target
	if c.cnames > r.Opt.MaxCNAME || c.seen[string(t.Lower())] {
		return Result{Rcode: dns.RcodeServFail, Answer: cn, Reason: "CNAME loop or chain too long", EDE: dns.EDEOther, Status: status}
	}
	c.seen[string(cn[0].Name.Lower())] = true
	sub := r.resolve(c, t, qtype, depth+1)
	sub.Answer = append(slices.Clone(cn), sub.Answer...)
	return sub
}
