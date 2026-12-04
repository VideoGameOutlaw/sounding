package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/tsig"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// Delta is one change of a zone, kept for IXFR (RFC 1995).
type Delta struct {
	From, To       uint32
	Deleted, Added []dns.RR
}

// Server answers DNS messages for a set of zones. Handle is transport
// independent; package serve puts it on UDP, TCP, TLS and HTTPS, and the
// lab calls it directly.
type Server struct {
	Opt Options
	// TSIGKeys allow dynamic UPDATE (RFC 2136) and zone transfers when
	// set. Without keys, UPDATE is refused and transfers are open.
	TSIGKeys map[dns.Name][]byte
	// RRL limits identical UDP responses per client network.
	RRL *RateLimiter
	// Now is the clock (TSIG times, RRL); defaults to time.Now.
	Now func() time.Time
	// CookieSecret keys server cookies (RFC 7873).
	CookieSecret []byte

	mu       sync.RWMutex
	onNotify func(zone dns.Name, serial uint32)
	zones    map[dns.Name]*zone.Zone
	journal  map[dns.Name][]Delta
}

// NewServer returns a server for the given zones.
func NewServer(zs ...*zone.Zone) *Server {
	s := &Server{zones: map[dns.Name]*zone.Zone{}, journal: map[dns.Name][]Delta{}}
	for _, z := range zs {
		s.AddZone(z)
	}
	return s
}

// AddZone adds or replaces a zone.
func (s *Server) AddZone(z *zone.Zone) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zones[z.Origin.Lower()] = z
}

// Zone returns the zone with this exact origin.
func (s *Server) Zone(origin dns.Name) *zone.Zone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.zones[origin.Lower()]
}

// OnNotify sets the function called when a NOTIFY for a served zone
// arrives. It is safe to call while the server runs.
func (s *Server) OnNotify(f func(zone dns.Name, serial uint32)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onNotify = f
}

// Journal returns the recorded deltas of a zone.
func (s *Server) Journal(origin dns.Name) []Delta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Delta{}, s.journal[origin.Lower()]...)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// findZone picks the most specific zone containing name.
func (s *Server) findZone(name dns.Name) *zone.Zone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for n := name; ; n = n.Parent() {
		if z := s.zones[n.Lower()]; z != nil {
			return z
		}
		if n == dns.Root {
			return nil
		}
	}
}

// Handle processes one request and returns zero or more response
// messages (zone transfers return several; rate limiting may return none).
func (s *Server) Handle(pkt []byte, src netip.Addr, tcp bool) [][]byte {
	var req dns.Msg
	if err := req.Unpack(pkt); err != nil || req.Response {
		if len(pkt) < 12 || err == nil {
			return nil
		}
		// FORMERR echoing the ID, as far as the header could be read.
		r := &dns.Msg{Header: dns.Header{ID: uint16(pkt[0])<<8 | uint16(pkt[1]), Response: true, Rcode: dns.RcodeFormErr}}
		b, _ := r.Pack()
		return [][]byte{b}
	}
	return s.respond(&req, pkt, src, tcp)
}

func (s *Server) respond(req *dns.Msg, pkt []byte, src netip.Addr, tcp bool) [][]byte {
	if v := req.EDNSVersion(); v > 0 {
		r := req.Reply()
		r.SetEDNS(1232, false)
		r.Rcode = dns.RcodeBadVers
		return pack(r)
	}
	switch req.Opcode {
	case dns.OpNotify:
		return s.notify(req)
	case dns.OpUpdate:
		return s.update(req, pkt)
	case dns.OpQuery:
	default:
		return pack(errorReply(req, dns.RcodeNotImp))
	}
	if len(req.Question) != 1 {
		return pack(errorReply(req, dns.RcodeFormErr))
	}
	q := req.Question[0]
	if q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR {
		if !tcp {
			r := errorReply(req, dns.RcodeSuccess)
			r.Truncated = true // transfers need TCP (RFC 5936 section 4.2)
			return pack(r)
		}
		return s.transfer(req, pkt)
	}
	z := s.findZone(q.Name)
	if z == nil {
		return pack(errorReply(req, dns.RcodeRefused))
	}
	resp := Answer(z, req, s.Opt)
	if !s.cookie(req, resp, src) {
		return pack(errorReply(req, dns.RcodeFormErr))
	}
	if !tcp && s.RRL != nil {
		switch s.RRL.Check(src, resp, s.now()) {
		case Drop:
			return nil
		case Slip:
			r := req.Reply()
			r.Truncated = true
			return pack(r)
		}
	}
	size := 65535
	if !tcp {
		size = min(req.UDPSize(), 4096)
	} else if _, ok := req.Option(dns.OptionPadding); ok {
		pad(resp)
	}
	b, err := resp.Truncate(size)
	if err != nil {
		r := req.Reply()
		r.Rcode = dns.RcodeServFail
		return pack(r)
	}
	return [][]byte{b}
}

// errorReply is an empty response with rcode rc. It carries an OPT record
// when the request did, as RFC 6891 section 7 requires.
func errorReply(req *dns.Msg, rc dns.Rcode) *dns.Msg {
	r := req.Reply()
	r.Rcode = rc
	if req.OPT() != nil {
		r.SetEDNS(1232, false)
	}
	return r
}

func pack(m *dns.Msg) [][]byte {
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return [][]byte{b}
}

// pad grows a response to a multiple of 468 bytes (RFC 8467).
func pad(m *dns.Msg) {
	b, err := m.Pack()
	if err != nil || m.OPT() == nil {
		return
	}
	n := (468 - (len(b)+4)%468) % 468
	m.AddOption(dns.Option{Code: dns.OptionPadding, Data: make([]byte, n)})
}

// cookie answers a client cookie with a server cookie bound to the
// client address (RFC 7873 section 5.2, simplified to an 8-byte HMAC).
// It reports false for a malformed cookie, which must get a bare FORMERR.
func (s *Server) cookie(req, resp *dns.Msg, src netip.Addr) bool {
	o, ok := req.Option(dns.OptionCookie)
	if !ok || resp.OPT() == nil {
		return true
	}
	client, _, err := dns.ParseCookie(o)
	if err != nil {
		return false
	}
	h := hmac.New(sha256.New, s.CookieSecret)
	h.Write(client[:])
	h.Write(src.AsSlice())
	resp.AddOption(dns.CookieOption(client, h.Sum(nil)[:8]))
	return true
}

func (s *Server) notify(req *dns.Msg) [][]byte {
	r := req.Reply()
	if len(req.Question) != 1 || s.Zone(req.Question[0].Name) == nil {
		r.Rcode = dns.RcodeNotAuth
		return pack(r)
	}
	r.Authoritative = true
	var serial uint32
	for _, a := range req.Answer {
		if soa, ok := a.Data.(*dns.SOA); ok {
			serial = soa.Serial
		}
	}
	s.mu.RLock()
	hook := s.onNotify
	s.mu.RUnlock()
	if hook != nil {
		hook(req.Question[0].Name, serial)
	}
	return pack(r)
}

// transfer serves AXFR (RFC 5936) and IXFR (RFC 1995), falling back to a
// full transfer when the journal cannot bridge the client's serial.
func (s *Server) transfer(req *dns.Msg, pkt []byte) [][]byte {
	q := req.Question[0]
	z := s.Zone(q.Name)
	r := req.Reply()
	if z == nil {
		r.Rcode = dns.RcodeNotAuth
		return pack(r)
	}
	if len(s.TSIGKeys) > 0 {
		if _, _, err := tsig.Verify(pkt, s.TSIGKeys, uint64(s.now().Unix()), nil); err != nil {
			r.Rcode = dns.RcodeNotAuth
			return pack(r)
		}
	}
	soa, _ := z.SOA()
	var body []dns.RR
	if q.Type == dns.TypeIXFR && len(req.Ns) == 1 {
		if cs, ok := req.Ns[0].Data.(*dns.SOA); ok {
			body = s.ixfrBody(z, soa, cs.Serial)
		}
	}
	if body == nil {
		body = []dns.RR{soa}
		for _, rr := range z.Records() {
			if rr.Type != dns.TypeSOA {
				body = append(body, rr)
			}
		}
		body = append(body, soa)
	}
	var out [][]byte
	for i := 0; i < len(body); i += 200 {
		m := req.Reply()
		m.Authoritative = true
		if i > 0 {
			m.Question = nil
		}
		m.Answer = body[i:min(i+200, len(body))]
		b, err := m.Pack()
		if err != nil {
			return nil
		}
		out = append(out, b)
	}
	return out
}

func (s *Server) ixfrBody(z *zone.Zone, soa dns.RR, from uint32) []dns.RR {
	cur := soa.Data.(*dns.SOA).Serial
	if from == cur {
		return []dns.RR{soa}
	}
	var body []dns.RR
	body = append(body, soa)
	serial := from
	for _, d := range s.Journal(z.Origin) {
		if d.From != serial {
			if len(body) > 1 {
				return nil
			}
			continue
		}
		old, nw := soa, soa
		old.Data = &dns.SOA{}
		*old.Data.(*dns.SOA) = *soa.Data.(*dns.SOA)
		old.Data.(*dns.SOA).Serial = d.From
		nw.Data = &dns.SOA{}
		*nw.Data.(*dns.SOA) = *soa.Data.(*dns.SOA)
		nw.Data.(*dns.SOA).Serial = d.To
		body = append(body, old)
		body = append(body, d.Deleted...)
		body = append(body, nw)
		body = append(body, d.Added...)
		serial = d.To
	}
	if serial != cur {
		return nil
	}
	return append(body, soa)
}
