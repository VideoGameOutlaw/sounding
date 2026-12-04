// Package resolver is an iterative, validating resolver: it walks down
// from the root, minimises query names (RFC 9156), caches with TTL decay
// and negative caching (RFC 2308), serves stale data (RFC 8767), uses
// validated NSEC aggressively (RFC 8198), picks servers by smoothed RTT,
// resists spoofing (random IDs and ports, 0x20, bailiwick rules) and
// validates DNSSEC from a root trust anchor (RFC 4035 section 5).
package resolver

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// Datagram is one packet arriving at the resolver.
type Datagram struct {
	Data []byte
	From netip.Addr
	Port uint16 // destination port it was sent to
}

// Network carries queries. Exchange returns every datagram that arrived
// for the query, in arrival order (forged ones included), and the RTT.
type Network interface {
	Exchange(port uint16, server netip.Addr, query []byte, tcp bool) ([]Datagram, time.Duration, error)
	Now() time.Time
}

// ErrTimeout is returned by networks when nothing answered.
var ErrTimeout = errors.New("timeout")

// Options switch features and defences on and off.
type Options struct {
	QNameMinimisation bool
	Randomise0x20     bool
	RandomPorts       bool
	RandomIDs         bool
	Bailiwick         bool
	Validate          bool
	ServeStale        bool
	AggressiveNSEC    bool
	MaxQueries        int
	MaxCNAME          int
}

// DefaultOptions turns everything on.
func DefaultOptions() Options {
	return Options{true, true, true, true, true, true, true, true, 60, 8}
}

// Event is one step of a resolution, for traces and the explainer.
type Event struct {
	Kind   string // query, answer, referral, spoof, timeout, lame, cache, aggressive, keys, validate, stale, note
	At     time.Duration
	Zone   dns.Name
	Server netip.Addr
	QName  dns.Name
	QType  dns.Type
	RTT    time.Duration
	Wire   []byte // the accepted response, if any
	Note   string
}

// Link is one zone in the chain of trust.
type Link struct {
	Zone    dns.Name
	DSTags  []uint16
	KeyTags []uint16
	Status  dnssec.Status
	Reason  string
}

// Result of one resolution.
type Result struct {
	Rcode   dns.Rcode
	Answer  []dns.RR
	Status  dnssec.Status
	Reason  string
	EDE     int // extended error code, -1 for none
	Stale   bool
	Queries int
	Trace   []Event
	Chain   []Link
}

type zoneInfo struct {
	name    dns.Name
	servers []netip.Addr
	status  dnssec.Status
	reason  string
	ds      []dns.RR
	keys    []dns.RR
	parent  *zoneInfo
	lame    map[netip.Addr]bool
	pending []dns.Name // name servers without addresses yet
}

// Resolver resolves names over a Network.
type Resolver struct {
	Net    Network
	Roots  []netip.Addr
	Anchor []dns.RR // DS records for the root zone
	Opt    Options
	Cache  *Cache
	Rand   *rand.Rand

	srtt    map[netip.Addr]time.Duration
	zones   map[dns.Name]*zoneInfo
	nextID  uint16
	Spoofed int // forged datagrams rejected so far
}

// New returns a resolver with a fresh cache.
func New(nw Network, roots []netip.Addr, anchor []dns.RR, seed uint64) *Resolver {
	return &Resolver{Net: nw, Roots: roots, Anchor: anchor, Opt: DefaultOptions(), Cache: NewCache(10000),
		Rand: rand.New(rand.NewPCG(seed, seed^0x5d)), srtt: map[netip.Addr]time.Duration{}, zones: map[dns.Name]*zoneInfo{}}
}

type run struct {
	start   time.Time
	trace   []Event
	queries int
	cnames  int
	seen    map[string]bool
}

func (r *Resolver) event(c *run, e Event) {
	e.At = r.Net.Now().Sub(c.start)
	c.trace = append(c.trace, e)
}

func (r *Resolver) root() *zoneInfo {
	z := r.zones[dns.Root]
	if z == nil {
		z = &zoneInfo{name: dns.Root, servers: slices.Clone(r.Roots), lame: map[netip.Addr]bool{}}
		switch {
		case !r.Opt.Validate:
			z.status, z.reason = dnssec.Indeterminate, "validation is off"
		case len(r.Anchor) == 0:
			z.status, z.reason = dnssec.Indeterminate, "no trust anchor"
		default:
			z.status, z.ds = dnssec.Secure, r.Anchor
		}
		r.zones[dns.Root] = z
	}
	return z
}

// Resolve answers qname/qtype, recording every step.
func (r *Resolver) Resolve(qname dns.Name, qtype dns.Type) Result {
	c := &run{start: r.Net.Now(), seen: map[string]bool{}}
	res := r.resolve(c, qname, qtype, 0)
	res.Trace, res.Queries = c.trace, c.queries
	res.Chain = r.chain(qname)
	// The last link is the answer data itself, signed by the final zone.
	final := Link{Zone: qname + " " + dns.Name(qtype.String()), Status: res.Status, Reason: res.Reason}
	if res.Status == dnssec.Bogus {
		for i, l := range res.Chain {
			if l.Status == dnssec.Bogus {
				res.Chain = res.Chain[:i+1] // the break is at this zone's keys
				final.Status, final.Reason = dnssec.Indeterminate, "not reached"
			}
		}
	}
	res.Chain = append(res.Chain, final)
	return res
}

func (r *Resolver) chain(qname dns.Name) []Link {
	z := r.deepest(qname)
	var out []Link
	for ; z != nil; z = z.parent {
		l := Link{Zone: z.name, Status: z.status, Reason: z.reason}
		for _, d := range z.ds {
			l.DSTags = append(l.DSTags, d.Data.(*dns.DS).KeyTag)
		}
		for _, k := range z.keys {
			l.KeyTags = append(l.KeyTags, dnssec.KeyTag(k.Data.(*dns.DNSKEY)))
		}
		out = append([]Link{l}, out...)
	}
	return out
}

func (r *Resolver) deepest(name dns.Name) *zoneInfo {
	z := r.root()
	for k := 1; k <= name.LabelCount(); k++ {
		if c := r.zones[name.Suffix(k).Lower()]; c != nil {
			z = c
		}
	}
	return z
}

func servfail(reason string, ede int, s dnssec.Status) Result {
	return Result{Rcode: dns.RcodeServFail, Reason: reason, EDE: ede, Status: s}
}

func (r *Resolver) resolve(c *run, qname dns.Name, qtype dns.Type, depth int) Result {
	now := r.Net.Now()
	if depth > 6 {
		return servfail("resolution nested too deeply", dns.EDEOther, dnssec.Indeterminate)
	}
	if e := r.Cache.Get(qname, qtype, now); e != nil {
		r.event(c, Event{Kind: "cache", QName: qname, QType: qtype, Note: fmt.Sprintf("%s entry, %d s left", e.Kind, e.TTLAt(now))})
		return fromEntry(e)
	}
	if qtype != dns.TypeCNAME {
		if e := r.Cache.Get(qname, dns.TypeCNAME, now); e != nil && e.Kind == KindPositive {
			r.event(c, Event{Kind: "cache", QName: qname, QType: dns.TypeCNAME, Note: "cached CNAME"})
			return r.follow(c, e.RRs, qtype, e.Status, depth)
		}
	}
	if res, ok := r.aggressive(c, qname, qtype, now); ok {
		return res
	}
	z := r.deepest(qname)
	if qtype == dns.TypeDS && z.name.Equal(qname) && z.parent != nil {
		z = z.parent // DS lives in the parent zone
	}
	labels := z.name.LabelCount() + 1
	for {
		if c.queries >= r.Opt.MaxQueries {
			return servfail("query budget exhausted (referral loop?)", dns.EDEOther, dnssec.Indeterminate)
		}
		if z.status == dnssec.Secure && z.keys == nil {
			r.fetchKeys(c, z)
		}
		if z.status == dnssec.Bogus {
			return servfail(z.reason, dns.EDEDNSSECBogus, dnssec.Bogus)
		}
		ask, askType := qname, qtype
		if r.Opt.QNameMinimisation && labels < qname.LabelCount() {
			ask, askType = qname.Suffix(labels), dns.TypeA
		}
		resp, err := r.query(c, z, ask, askType)
		if err != nil && len(z.pending) > 0 {
			r.resolvePending(c, z) // try name servers that had no glue
			continue
		}
		if err != nil {
			if r.Opt.ServeStale {
				if e := r.Cache.GetStale(qname, qtype, r.Net.Now()); e != nil {
					r.event(c, Event{Kind: "stale", QName: qname, QType: qtype, Note: "upstream failed; serving expired data"})
					res := fromEntry(e)
					res.Stale, res.EDE = true, dns.EDEStaleAnswer
					return res
				}
			}
			return servfail(err.Error(), dns.EDENoReachableAuth, dnssec.Indeterminate)
		}
		if child, ok := r.referral(c, z, resp, ask); ok {
			if child == nil {
				return servfail(z.reason, dns.EDEDNSSECBogus, dnssec.Bogus)
			}
			z, labels = child, child.name.LabelCount()+1
			continue
		}
		if !ask.Equal(qname) {
			if resp.Rcode == dns.RcodeNXDomain {
				// RFC 8020: nothing exists below an NXDOMAIN name.
				return r.final(c, z, resp, qname, qtype, ask, depth)
			}
			labels++
			continue
		}
		return r.final(c, z, resp, qname, qtype, qname, depth)
	}
}

func fromEntry(e *Entry) Result {
	res := Result{Status: e.Status, EDE: -1}
	switch e.Kind {
	case KindPositive:
		res.Answer = e.RRs
	case KindNXDomain:
		res.Rcode = dns.RcodeNXDomain
	}
	return res
}

// aggressive answers NXDOMAIN from cached, validated NSEC records.
func (r *Resolver) aggressive(c *run, qname dns.Name, qtype dns.Type, now time.Time) (Result, bool) {
	if !r.Opt.AggressiveNSEC || !r.Opt.Validate {
		return Result{}, false
	}
	z := r.deepest(qname)
	if z.status != dnssec.Secure {
		return Result{}, false
	}
	nsecs := r.Cache.NSECs(z.name, now)
	if len(nsecs) == 0 || dnssec.ProveNXDOMAIN(qname, z.name, nsecs) != nil {
		return Result{}, false
	}
	r.event(c, Event{Kind: "aggressive", Zone: z.name, QName: qname, QType: qtype,
		Note: "cached NSEC records prove the name does not exist: " + dnssec.Describe(nsecs)})
	return Result{Rcode: dns.RcodeNXDomain, Status: dnssec.Secure, Reason: "synthesised from cached NSEC (RFC 8198)", EDE: -1}, true
}

// fetchKeys gets and authenticates a zone's DNSKEY RRset with its DS.
func (r *Resolver) fetchKeys(c *run, z *zoneInfo) {
	resp, err := r.query(c, z, z.name, dns.TypeDNSKEY)
	if err != nil {
		z.status, z.reason = dnssec.Bogus, "cannot fetch DNSKEY for "+string(z.name)+": "+err.Error()
		return
	}
	var set *dnssec.RRset
	for _, s := range dnssec.Group(resp.Answer) {
		if s.Type == dns.TypeDNSKEY && s.Name.Equal(z.name) {
			set = s
		}
	}
	if set == nil {
		z.status, z.reason = dnssec.Bogus, "no DNSKEY at "+string(z.name)
		r.event(c, Event{Kind: "keys", Zone: z.name, Note: z.reason})
		return
	}
	if err := dnssec.VerifyKeys(set, z.ds, uint32(r.Net.Now().Unix())); err != nil {
		z.status, z.reason = dnssec.Bogus, fmt.Sprintf("DNSKEY of %s: %v", z.name, err)
		r.event(c, Event{Kind: "keys", Zone: z.name, Note: z.reason})
		return
	}
	z.keys = set.RRs
	r.event(c, Event{Kind: "keys", Zone: z.name, Note: fmt.Sprintf("%d DNSKEYs authenticated by DS", len(set.RRs))})
}

// referral recognises a delegation in resp and returns the child zone.
// It returns (nil, true) when the delegation is bogus.
func (r *Resolver) referral(c *run, z *zoneInfo, resp *dns.Msg, ask dns.Name) (*zoneInfo, bool) {
	if resp.Authoritative || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) > 0 {
		return nil, false
	}
	var cut dns.Name
	var hosts []dns.Name
	var ttl uint32
	for _, rr := range resp.Ns {
		if rr.Type == dns.TypeNS {
			cut, ttl = rr.Name.Lower(), rr.TTL
			hosts = append(hosts, rr.Data.(*dns.NS).Host)
		}
	}
	if cut == "" {
		return nil, false
	}
	// A referral must lead strictly downwards, inside the current zone,
	// towards the name asked (bailiwick and loop protection).
	if !cut.IsSubdomainOf(z.name) || cut.Equal(z.name) || !ask.IsSubdomainOf(cut) {
		r.event(c, Event{Kind: "lame", Zone: z.name, QName: ask, Note: "referral to " + string(cut) + " does not lead down: ignored"})
		return nil, false
	}
	child := &zoneInfo{name: cut, parent: z, lame: map[netip.Addr]bool{}, status: dnssec.Insecure}
	switch z.status {
	case dnssec.Secure:
		v := dnssec.ValidateResponse(resp, z.name, z.keys, uint32(r.Net.Now().Unix()))
		switch {
		case v.Status == dnssec.Secure && v.DS != nil:
			child.status, child.ds = dnssec.Secure, v.DS
		case v.Status == dnssec.Insecure || v.Status == dnssec.Secure:
			child.status, child.reason = dnssec.Insecure, "parent proves there is no DS"
		default:
			z.reason = "delegation to " + string(cut) + ": " + v.Reason
			r.event(c, Event{Kind: "validate", Zone: z.name, Note: z.reason})
			return nil, true
		}
	default:
		child.status, child.reason = z.status, z.reason
	}
	glued := map[dns.Name]bool{}
	for _, rr := range resp.Extra {
		if rr.Type != dns.TypeA && rr.Type != dns.TypeAAAA {
			continue
		}
		named := false
		for _, h := range hosts {
			named = named || h.Equal(rr.Name)
		}
		if !named || r.Opt.Bailiwick && !rr.Name.IsSubdomainOf(z.name) {
			r.event(c, Event{Kind: "note", Zone: z.name, Note: "dropped out-of-bailiwick glue " + rr.String()})
			continue
		}
		if a, ok := rr.Data.(*dns.A); ok {
			child.servers = append(child.servers, a.Addr)
			glued[rr.Name.Lower()] = true
		}
	}
	for _, h := range hosts {
		if !glued[h.Lower()] {
			child.pending = append(child.pending, h)
		}
	}
	if len(child.servers) == 0 {
		r.resolvePending(c, child)
	}
	if len(child.servers) == 0 {
		r.event(c, Event{Kind: "lame", Zone: cut, Note: "no address for any name server"})
		return nil, false
	}
	r.zones[cut.Lower()] = child
	r.Cache.Put(&Entry{Name: cut, Type: dns.TypeNS, Kind: KindPositive, RRs: nsOnly(resp.Ns), Status: child.status,
		Stored: r.Net.Now(), Expires: r.Net.Now().Add(time.Duration(ttl) * time.Second), Trusted: 2})
	r.event(c, Event{Kind: "referral", Zone: z.name, QName: ask, Note: fmt.Sprintf("delegated to %s (%s), %d servers", cut, child.status, len(child.servers))})
	return child, true
}

func nsOnly(rs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, r := range rs {
		if r.Type == dns.TypeNS {
			out = append(out, r)
		}
	}
	return out
}

// resolvePending looks up addresses of name servers that came without glue.
func (r *Resolver) resolvePending(c *run, z *zoneInfo) {
	hosts := z.pending
	z.pending = nil
	for _, h := range hosts {
		r.event(c, Event{Kind: "note", Zone: z.name, QName: h, Note: "resolving name server address for " + string(h)})
		sub := r.resolve(c, h, dns.TypeA, 1)
		for _, a := range sub.Answer {
			if ad, ok := a.Data.(*dns.A); ok && a.Name.Equal(h) {
				z.servers = append(z.servers, ad.Addr)
			}
		}
	}
}
