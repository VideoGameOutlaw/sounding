package auth

import (
	"net/netip"
	"sync"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/tsig"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// update applies an RFC 2136 dynamic update. It requires a valid TSIG.
// Signed zones are not re-signed; the lab only updates unsigned zones.
func (s *Server) update(req *dns.Msg, pkt []byte) [][]byte {
	r := req.Reply()
	reply := func(code dns.Rcode, mac []byte, key dns.Name) [][]byte {
		r.Rcode = code
		if mac != nil {
			b, _, err := tsig.Sign(r, key, s.TSIGKeys[key], uint64(s.now().Unix()), mac)
			if err == nil {
				return [][]byte{b}
			}
		}
		return pack(r)
	}
	if len(s.TSIGKeys) == 0 {
		return reply(dns.RcodeRefused, nil, "")
	}
	key, mac, err := tsig.Verify(pkt, s.TSIGKeys, uint64(s.now().Unix()), nil)
	if err != nil {
		return reply(dns.RcodeNotAuth, nil, "")
	}
	for k := range s.TSIGKeys {
		if k.Equal(key) {
			key = k
		}
	}
	if len(req.Question) != 1 || req.Question[0].Type != dns.TypeSOA {
		return reply(dns.RcodeFormErr, mac, key)
	}
	z := s.Zone(req.Question[0].Name)
	if z == nil {
		return reply(dns.RcodeNotAuth, mac, key)
	}
	s.mu.Lock() // one update at a time per server
	defer s.mu.Unlock()
	if code := prerequisites(z, req.Answer); code != dns.RcodeSuccess {
		return reply(code, mac, key)
	}
	for _, u := range req.Ns {
		if !u.Name.IsSubdomainOf(z.Origin) {
			return reply(dns.RcodeNotZone, mac, key)
		}
	}
	before := z.Serial()
	var del, add []dns.RR
	for _, u := range req.Ns {
		switch u.Class {
		case dns.ClassINET:
			if u.Type == dns.TypeSOA || u.Data == nil {
				continue
			}
			if len(z.RRset(u.Name, dns.TypeCNAME)) > 0 && u.Type != dns.TypeCNAME {
				continue // RFC 2136 3.4.2.2: no data beside a CNAME
			}
			if z.Add(u) == nil {
				add = append(add, u)
			}
		case dns.ClassANY:
			apex := u.Name.Equal(z.Origin)
			for _, rr := range rrsetsAt(z, u.Name, u.Type) {
				if apex && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
					continue
				}
				if z.Delete(rr) {
					del = append(del, rr)
				}
			}
		case dns.ClassNONE:
			if u.Type == dns.TypeSOA {
				continue
			}
			for _, have := range z.RRset(u.Name, u.Type) {
				if dns.RDataEqual(have.Data, u.Data) && z.Delete(have) {
					del = append(del, have)
				}
			}
		}
	}
	if len(del)+len(add) > 0 {
		soa, _ := z.SOA()
		old := soa
		nw := soa.Copy()
		nw.Data.(*dns.SOA).Serial = before + 1
		z.Delete(old)
		z.MustAdd(nw)
		s.journal[z.Origin.Lower()] = append(s.journal[z.Origin.Lower()], Delta{From: before, To: before + 1, Deleted: del, Added: add})
	}
	return reply(dns.RcodeSuccess, mac, key)
}

func rrsetsAt(z *zone.Zone, name dns.Name, t dns.Type) []dns.RR {
	n := z.Node(name)
	if n == nil {
		return nil
	}
	var out []dns.RR
	for tt, set := range n.Sets {
		if t == dns.TypeANY || t == tt {
			out = append(out, set...)
		}
	}
	return out
}

// prerequisites evaluates RFC 2136 section 3.2.
func prerequisites(z *zone.Zone, pre []dns.RR) dns.Rcode {
	exact := map[string][]dns.RR{}
	for _, p := range pre {
		if !p.Name.IsSubdomainOf(z.Origin) {
			return dns.RcodeNotZone
		}
		switch p.Class {
		case dns.ClassANY:
			if p.Type == dns.TypeANY {
				if !z.Exists(p.Name) {
					return dns.RcodeNXDomain
				}
			} else if len(z.RRset(p.Name, p.Type)) == 0 {
				return dns.RcodeNXRRSet
			}
		case dns.ClassNONE:
			if p.Type == dns.TypeANY {
				if z.Exists(p.Name) {
					return dns.RcodeYXDomain
				}
			} else if len(z.RRset(p.Name, p.Type)) > 0 {
				return dns.RcodeYXRRSet
			}
		case dns.ClassINET:
			k := string(p.Name.Lower()) + "/" + p.Type.String()
			exact[k] = append(exact[k], p)
		default:
			return dns.RcodeFormErr
		}
	}
	for _, want := range exact {
		have := z.RRset(want[0].Name, want[0].Type)
		if len(have) != len(want) {
			return dns.RcodeNXRRSet
		}
		for _, w := range want {
			found := false
			for _, h := range have {
				found = found || dns.RDataEqual(h.Data, w.Data)
			}
			if !found {
				return dns.RcodeNXRRSet
			}
		}
	}
	return dns.RcodeSuccess
}

// RRL decisions.
const (
	Allow = iota
	Slip
	Drop
)

// RateLimiter is response rate limiting: a token bucket per client /24
// (IPv6 /56) and response identity, as in BIND's RRL. Every Slip-th
// limited response is sent truncated so real clients retry over TCP.
type RateLimiter struct {
	PerSecond float64
	Burst     float64
	SlipEvery int

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	limited int
}

// NewRateLimiter returns a limiter allowing perSecond identical responses.
func NewRateLimiter(perSecond float64) *RateLimiter {
	return &RateLimiter{PerSecond: perSecond, Burst: perSecond, SlipEvery: 2, buckets: map[string]*bucket{}}
}

// Check accounts one response to src and decides what to do with it.
func (l *RateLimiter) Check(src netip.Addr, resp *dns.Msg, now time.Time) int {
	bits := 24
	if src.Is6() && !src.Is4In6() {
		bits = 56
	}
	p, _ := src.Prefix(bits)
	id := p.String() + "|" + resp.Rcode.String()
	if len(resp.Question) > 0 {
		id += "|" + string(resp.Question[0].Name.Lower()) + "|" + resp.Question[0].Type.String()
	}
	if resp.Rcode == dns.RcodeNXDomain {
		id = p.String() + "|nx" // all NXDOMAINs from one network share a bucket
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 100000 {
		l.buckets = map[string]*bucket{} // bounded memory under spoofed floods
	}
	b := l.buckets[id]
	if b == nil {
		b = &bucket{tokens: l.Burst, last: now}
		l.buckets[id] = b
	}
	b.tokens = min(l.Burst, b.tokens+now.Sub(b.last).Seconds()*l.PerSecond)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return Allow
	}
	b.limited++
	if l.SlipEvery > 0 && b.limited%l.SlipEvery == 0 {
		return Slip
	}
	return Drop
}
