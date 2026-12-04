package dnssec

import (
	"errors"
	"fmt"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Status is a validation outcome (RFC 4033 section 5).
type Status int

// The four security states.
const (
	Indeterminate Status = iota
	Secure
	Insecure
	Bogus
)

func (s Status) String() string {
	return [...]string{"indeterminate", "secure", "insecure", "bogus"}[s]
}

// RRset groups records with the same owner, type and class.
type RRset struct {
	Name dns.Name
	Type dns.Type
	RRs  []dns.RR
	Sigs []dns.RR
}

// Group collects RRsets from records and attaches their RRSIGs.
func Group(rs []dns.RR) []*RRset {
	var out []*RRset
	find := func(n dns.Name, t dns.Type) *RRset {
		for _, s := range out {
			if s.Type == t && s.Name.Equal(n) {
				return s
			}
		}
		s := &RRset{Name: n, Type: t}
		out = append(out, s)
		return s
	}
	for _, r := range rs {
		if r.Type == dns.TypeOPT {
			continue
		}
		if r.Type == dns.TypeRRSIG {
			s := find(r.Name, r.Data.(*dns.RRSIG).TypeCovered)
			s.Sigs = append(s.Sigs, r)
			continue
		}
		s := find(r.Name, r.Type)
		s.RRs = append(s.RRs, r)
	}
	return out
}

// VerifyRRset checks the set against the zone's DNSKEYs and returns the
// RRSIG that verified. The error explains the last failure.
func VerifyRRset(s *RRset, keys []dns.RR, now uint32) (dns.RR, error) {
	if len(s.RRs) == 0 {
		return dns.RR{}, errors.New("RRSIG without data")
	}
	if len(s.Sigs) == 0 {
		return dns.RR{}, fmt.Errorf("%s/%s has no RRSIG", s.Name, s.Type)
	}
	err := ErrNoKey
	for _, sig := range s.Sigs {
		for _, k := range keys {
			e := Verify(s.RRs, sig, k, now)
			if e == nil {
				return sig, nil
			}
			if e != ErrNoKey {
				err = e
			}
		}
	}
	return dns.RR{}, fmt.Errorf("%s/%s: %w", s.Name, s.Type, err)
}

// VerifyKeys checks a DNSKEY RRset against DS records from the parent:
// some DS must match a key that signs the set (RFC 4035 section 5.2).
func VerifyKeys(keys *RRset, ds []dns.RR, now uint32) error {
	var last error = errors.New("no DS matches any DNSKEY")
	for _, d := range ds {
		dd := d.Data.(*dns.DS)
		if !Supported(dd.Algorithm) {
			continue
		}
		for _, k := range keys.RRs {
			if !DSMatches(dd, k) {
				continue
			}
			for _, sig := range keys.Sigs {
				if e := Verify(keys.RRs, sig, k, now); e == nil {
					return nil
				} else if e != ErrNoKey {
					last = fmt.Errorf("DNSKEY %d: %w", KeyTag(k.Data.(*dns.DNSKEY)), e)
				}
			}
			if last.Error() == "no DS matches any DNSKEY" {
				last = fmt.Errorf("DNSKEY %d matches DS but does not sign the key set", KeyTag(k.Data.(*dns.DNSKEY)))
			}
		}
	}
	return last
}

// Result describes how a response validated.
type Result struct {
	Status Status
	Reason string
	// Delegation is set when the response is a referral; DS holds the
	// verified DS set (nil for a proven-insecure delegation).
	Delegation dns.Name
	DS         []dns.RR
}

func bogus(f string, a ...any) Result { return Result{Status: Bogus, Reason: fmt.Sprintf(f, a...)} }

// ValidateResponse checks a response from zoneName against that zone's
// trusted DNSKEYs: every RRset the zone signs must verify, and negative or
// wildcard answers must carry proofs.
func ValidateResponse(m *dns.Msg, zoneName dns.Name, keys []dns.RR, now uint32) Result {
	q := m.Question[0]
	var proofs []dns.RR
	verified := map[*RRset]bool{}
	sets := Group(append(append([]dns.RR{}, m.Answer...), m.Ns...))
	var dnameOK []dns.RR
	for _, s := range sets {
		if !s.Name.IsSubdomainOf(zoneName) {
			continue // other zones are validated with their own keys
		}
		if s.Type == dns.TypeNS && !s.Name.Equal(zoneName) {
			continue // delegation NS records are not signed (RFC 4035 2.2)
		}
		if s.Type == dns.TypeCNAME && len(s.Sigs) == 0 && synthesised(s, dnameOK) {
			continue // CNAME synthesised from a verified DNAME
		}
		sig, err := VerifyRRset(s, keys, now)
		if err != nil {
			return bogus("%v", err)
		}
		if d := sig.Data.(*dns.RRSIG); !d.Signer.Equal(zoneName) {
			return bogus("%s/%s signed by %s, not %s", s.Name, s.Type, d.Signer, zoneName)
		}
		verified[s] = true
		if s.Type == dns.TypeDNAME {
			dnameOK = append(dnameOK, s.RRs[0])
		}
		if s.Type == dns.TypeNSEC || s.Type == dns.TypeNSEC3 {
			proofs = append(proofs, s.RRs...)
		}
	}
	// Follow the answer chain to the final name.
	name := q.Name
	seen := map[dns.Name]bool{name.Lower(): true}
	for moved := true; moved; {
		moved = false
		for _, s := range sets {
			if s.Name.Equal(name) && s.Type == dns.TypeCNAME && q.Type != dns.TypeCNAME {
				name = s.RRs[0].Data.(*dns.CNAME).Target
				if seen[name.Lower()] {
					return Result{Status: Secure, Reason: "CNAME chain loops; every link verified"}
				}
				seen[name.Lower()] = true
				moved = true
				break
			}
		}
	}
	for _, s := range sets {
		if !verified[s] || s.Type == dns.TypeNSEC || s.Type == dns.TypeNSEC3 || s.Type == dns.TypeSOA && !s.Name.Equal(q.Name) {
			continue
		}
		sig := s.Sigs[0].Data.(*dns.RRSIG)
		if int(sig.Labels) < s.Name.LabelCount() && !s.Name.IsWildcard() {
			if err := ProveWildcardAnswer(s.Name, int(sig.Labels), zoneName, proofs); err != nil {
				if errors.Is(err, ErrOptOut) {
					return Result{Status: Insecure, Reason: err.Error()}
				}
				return bogus("wildcard answer for %s: %v", s.Name, err)
			}
		}
	}
	if !name.IsSubdomainOf(zoneName) {
		return Result{Status: Secure, Reason: "chain leaves the zone"}
	}
	hasAnswer := false
	for _, r := range m.Answer {
		if r.Name.Equal(name) && (r.Type == q.Type || q.Type == dns.TypeANY) {
			hasAnswer = true
		}
	}
	if hasAnswer {
		return Result{Status: Secure, Reason: "answer verified"}
	}
	// Referral?
	if !m.Authoritative && m.Rcode == dns.RcodeSuccess {
		for _, s := range sets {
			if s.Type == dns.TypeNS && !s.Name.Equal(zoneName) && name.IsSubdomainOf(s.Name) {
				for _, d := range sets {
					if d.Type == dns.TypeDS && d.Name.Equal(s.Name) && verified[d] {
						return Result{Status: Secure, Reason: "signed delegation", Delegation: s.Name, DS: d.RRs}
					}
				}
				err := ProveNODATA(s.Name, dns.TypeDS, zoneName, proofs)
				if err == nil || errors.Is(err, ErrOptOut) {
					return Result{Status: Insecure, Reason: "delegation without DS is proven", Delegation: s.Name}
				}
				return bogus("delegation to %s has neither DS nor proof: %v", s.Name, err)
			}
		}
	}
	switch m.Rcode {
	case dns.RcodeNXDomain:
		if err := ProveNXDOMAIN(name, zoneName, proofs); err != nil {
			if errors.Is(err, ErrOptOut) {
				return Result{Status: Insecure, Reason: err.Error()}
			}
			return bogus("NXDOMAIN for %s: %v", name, err)
		}
		return Result{Status: Secure, Reason: "nonexistence proven"}
	case dns.RcodeSuccess:
		if err := ProveNODATA(name, q.Type, zoneName, proofs); err != nil {
			if errors.Is(err, ErrOptOut) {
				return Result{Status: Insecure, Reason: err.Error()}
			}
			return bogus("NODATA for %s/%s: %v", name, q.Type, err)
		}
		return Result{Status: Secure, Reason: "no such type proven"}
	}
	return Result{Status: Indeterminate, Reason: "rcode " + m.Rcode.String()}
}

// synthesised checks a CNAME against RFC 6672: owner = prefix + DNAME
// owner and target = prefix + DNAME target.
func synthesised(s *RRset, dnames []dns.RR) bool {
	if len(s.RRs) != 1 {
		return false
	}
	t := s.RRs[0].Data.(*dns.CNAME).Target
	for _, d := range dnames {
		if !s.Name.IsSubdomainOf(d.Name) || s.Name.Equal(d.Name) {
			continue
		}
		l := s.Name.Labels()
		want, err := dns.FromLabels(append(l[:len(l)-d.Name.LabelCount()], d.Data.(*dns.DNAME).Target.Labels()...))
		if err == nil && want.Equal(t) {
			return true
		}
	}
	return false
}
