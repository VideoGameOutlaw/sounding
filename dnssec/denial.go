package dnssec

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// MaxIterations is the NSEC3 iteration count above which a validator
// treats the zone as insecure (RFC 9276 section 3.2).
const MaxIterations = 150

// ErrOptOut means the proof only shows the name lies in an opt-out span:
// the answer is insecure, not bogus (RFC 5155 section 9.2).
var ErrOptOut = errors.New("covered by an opt-out NSEC3: insecure")

// ErrNoProof means the records do not prove what was claimed.
type ErrNoProof struct{ Why string }

func (e *ErrNoProof) Error() string { return "no denial proof: " + e.Why }

func noProof(f string, a ...any) error { return &ErrNoProof{Why: fmt.Sprintf(f, a...)} }

func hasType(ts []dns.Type, t dns.Type) bool { return slices.Contains(ts, t) }

// nsecCovers reports whether NSEC rr proves that name has no records
// (owner < name < next in canonical order, wrapping at the zone apex). An
// NSEC from a delegation point or a DNAME owner cannot deny names below it.
func nsecCovers(rr dns.RR, name dns.Name) bool {
	n := rr.Data.(*dns.NSEC)
	owner := rr.Name
	if name.IsSubdomainOf(owner) && !name.Equal(owner) {
		if hasType(n.Types, dns.TypeDNAME) || hasType(n.Types, dns.TypeNS) && !hasType(n.Types, dns.TypeSOA) {
			return false
		}
	}
	if dns.Compare(owner, name) >= 0 {
		return false
	}
	return dns.Compare(name, n.Next) < 0 || dns.Compare(n.Next, owner) <= 0
}

// nsecDenies is nsecCovers minus the empty non-terminal case: if the next
// name lies below name, name exists (it has descendants) even though no
// NSEC is owned by it.
func nsecDenies(rr dns.RR, name dns.Name) bool {
	return nsecCovers(rr, name) && !rr.Data.(*dns.NSEC).Next.IsSubdomainOf(name)
}

func findNSEC(nsecs []dns.RR, f func(dns.RR) bool) (dns.RR, bool) {
	for _, r := range nsecs {
		if r.Type == dns.TypeNSEC && f(r) {
			return r, true
		}
	}
	return dns.RR{}, false
}

// nsecClosestEncloser derives the closest encloser from a covering NSEC:
// the longest ancestor qname shares with the NSEC owner or its next name.
func nsecClosestEncloser(qname dns.Name, cover dns.RR) dns.Name {
	a := dns.CommonSuffix(qname, cover.Name)
	b := dns.CommonSuffix(qname, cover.Data.(*dns.NSEC).Next)
	if b.LabelCount() > a.LabelCount() {
		return b
	}
	return a
}

// ProveNXDOMAIN checks that verified NSEC or NSEC3 records show qname
// does not exist and no wildcard could have matched it.
func ProveNXDOMAIN(qname, zoneName dns.Name, nsecs []dns.RR) error {
	if isNSEC3(nsecs) {
		return nsec3NXDOMAIN(qname, zoneName, nsecs)
	}
	cover, ok := findNSEC(nsecs, func(r dns.RR) bool { return nsecDenies(r, qname) })
	if !ok {
		return noProof("no NSEC covers %s", qname)
	}
	ce := nsecClosestEncloser(qname, cover)
	wc, _ := ce.Prepend("*")
	if _, ok := findNSEC(nsecs, func(r dns.RR) bool { return nsecDenies(r, wc) }); !ok {
		return noProof("no NSEC denies the wildcard %s", wc)
	}
	return nil
}

// ProveNODATA checks that qname exists (or a wildcard matched it) but has
// no qtype records. For DS at an unsigned delegation it may return
// ErrOptOut, which means "insecure delegation".
func ProveNODATA(qname dns.Name, qtype dns.Type, zoneName dns.Name, nsecs []dns.RR) error {
	if isNSEC3(nsecs) {
		return nsec3NODATA(qname, qtype, zoneName, nsecs)
	}
	if m, ok := findNSEC(nsecs, func(r dns.RR) bool { return r.Name.Equal(qname) }); ok {
		ts := m.Data.(*dns.NSEC).Types
		if hasType(ts, qtype) || hasType(ts, dns.TypeCNAME) {
			return noProof("NSEC at %s lists %s or CNAME", qname, qtype)
		}
		if qtype != dns.TypeDS && hasType(ts, dns.TypeNS) && !hasType(ts, dns.TypeSOA) {
			return noProof("NSEC at %s is from the parent side of a delegation", qname)
		}
		return nil
	}
	// Empty non-terminal: an NSEC covering qname whose next name is below it.
	if _, ok := findNSEC(nsecs, func(r dns.RR) bool {
		next := r.Data.(*dns.NSEC).Next
		return nsecCovers(r, qname) && next.IsSubdomainOf(qname) && !next.Equal(qname)
	}); ok {
		return nil
	}
	// Wildcard NODATA: qname does not exist, *.CE exists without qtype.
	cover, ok := findNSEC(nsecs, func(r dns.RR) bool { return nsecDenies(r, qname) })
	if !ok {
		return noProof("no NSEC matches or covers %s", qname)
	}
	ce := nsecClosestEncloser(qname, cover)
	wc, _ := ce.Prepend("*")
	m, ok := findNSEC(nsecs, func(r dns.RR) bool { return r.Name.Equal(wc) })
	if !ok {
		return noProof("no NSEC for wildcard %s", wc)
	}
	ts := m.Data.(*dns.NSEC).Types
	if hasType(ts, qtype) || hasType(ts, dns.TypeCNAME) {
		return noProof("wildcard %s has %s", wc, qtype)
	}
	return nil
}

// ProveWildcardAnswer checks that a positive answer synthesised from a
// wildcard (RRSIG labels < owner labels) is legitimate: the next closer
// name (and so qname) must not exist.
func ProveWildcardAnswer(qname dns.Name, sigLabels int, zoneName dns.Name, nsecs []dns.RR) error {
	if sigLabels >= qname.LabelCount() {
		return nil
	}
	nc := qname.Suffix(sigLabels + 1)
	if isNSEC3(nsecs) {
		c, ok := nsec3Find(nsecs, zoneName, func(r dns.RR, h []byte) bool { return nsec3Covers(r, h) }, nc)
		if !ok {
			return noProof("no NSEC3 covers next closer %s", nc)
		}
		if optOut(c) {
			return ErrOptOut
		}
		return nil
	}
	// Denying qname is not enough: the next closer name must not exist
	// either, or the wildcard would not apply (RFC 4035 section 5.3.4).
	if _, ok := findNSEC(nsecs, func(r dns.RR) bool { return nsecDenies(r, nc) }); !ok {
		return noProof("no NSEC shows next closer %s does not exist", nc)
	}
	return nil
}

func isNSEC3(rs []dns.RR) bool {
	for _, r := range rs {
		if r.Type == dns.TypeNSEC3 {
			return true
		}
	}
	return false
}

func optOut(r dns.RR) bool { return r.Data.(*dns.NSEC3).Flags&1 != 0 }

func ownerHash(r dns.RR) []byte {
	l := r.Name.Labels()
	if len(l) == 0 {
		return nil
	}
	h, err := dns.DecodeBase32Hex(l[0])
	if err != nil {
		return nil
	}
	return h
}

// nsec3Covers: owner hash < h < next hash, wrapping at the end of the chain.
func nsec3Covers(r dns.RR, h []byte) bool {
	o, n := ownerHash(r), r.Data.(*dns.NSEC3).NextHashed
	if o == nil {
		return false
	}
	if compareBytes(o, n) < 0 {
		return compareBytes(o, h) < 0 && compareBytes(h, n) < 0
	}
	return compareBytes(o, h) < 0 || compareBytes(h, n) < 0
}

func nsec3Matches(r dns.RR, h []byte) bool {
	o := ownerHash(r)
	return o != nil && string(o) == string(h)
}

// nsec3Find hashes name with the parameters of each usable NSEC3 and
// returns the first record satisfying f.
func nsec3Find(rs []dns.RR, zoneName dns.Name, f func(dns.RR, []byte) bool, name dns.Name) (dns.RR, bool) {
	for _, r := range rs {
		if r.Type != dns.TypeNSEC3 || !r.Name.Parent().Equal(zoneName) {
			continue
		}
		p := r.Data.(*dns.NSEC3)
		if p.HashAlg != 1 {
			continue
		}
		if f(r, HashName(name, p.Iterations, p.Salt)) {
			return r, true
		}
	}
	return dns.RR{}, false
}

func checkParams(rs []dns.RR) error {
	for _, r := range rs {
		if r.Type == dns.TypeNSEC3 && r.Data.(*dns.NSEC3).Iterations > MaxIterations {
			return ErrOptOut // RFC 9276: too many iterations, treat as insecure
		}
	}
	return nil
}

// closestEncloser implements the closest encloser proof of RFC 5155
// section 8.3: the longest ancestor of qname with a matching NSEC3 whose
// one-label-longer "next closer" name is covered.
func closestEncloser(qname, zoneName dns.Name, rs []dns.RR) (ce, nc dns.Name, cover dns.RR, err error) {
	zl := zoneName.LabelCount()
	for k := qname.LabelCount(); k >= zl; k-- {
		cand := qname.Suffix(k)
		m, ok := nsec3Find(rs, zoneName, nsec3Matches, cand)
		if !ok {
			continue
		}
		ts := m.Data.(*dns.NSEC3).Types
		if hasType(ts, dns.TypeDNAME) || hasType(ts, dns.TypeNS) && !hasType(ts, dns.TypeSOA) && k < qname.LabelCount() {
			return "", "", dns.RR{}, noProof("closest encloser %s is a delegation or DNAME", cand)
		}
		if k == qname.LabelCount() {
			return cand, "", dns.RR{}, noProof("%s exists", qname)
		}
		nc = qname.Suffix(k + 1)
		c, ok := nsec3Find(rs, zoneName, nsec3Covers, nc)
		if !ok {
			return "", "", dns.RR{}, noProof("no NSEC3 covers next closer %s", nc)
		}
		return cand, nc, c, nil
	}
	return "", "", dns.RR{}, noProof("no closest encloser for %s", qname)
}

func nsec3NXDOMAIN(qname, zoneName dns.Name, rs []dns.RR) error {
	if err := checkParams(rs); err != nil {
		return err
	}
	ce, _, cover, err := closestEncloser(qname, zoneName, rs)
	if err != nil {
		return err
	}
	wc, _ := ce.Prepend("*")
	if _, ok := nsec3Find(rs, zoneName, nsec3Covers, wc); !ok {
		return noProof("no NSEC3 covers wildcard %s", wc)
	}
	if optOut(cover) {
		return ErrOptOut
	}
	return nil
}

func nsec3NODATA(qname dns.Name, qtype dns.Type, zoneName dns.Name, rs []dns.RR) error {
	if err := checkParams(rs); err != nil {
		return err
	}
	if m, ok := nsec3Find(rs, zoneName, nsec3Matches, qname); ok {
		ts := m.Data.(*dns.NSEC3).Types
		if hasType(ts, qtype) || hasType(ts, dns.TypeCNAME) {
			return noProof("NSEC3 for %s lists %s or CNAME", qname, qtype)
		}
		if qtype != dns.TypeDS && hasType(ts, dns.TypeNS) && !hasType(ts, dns.TypeSOA) {
			return noProof("NSEC3 for %s is from the parent side of a delegation", qname)
		}
		return nil
	}
	ce, _, cover, err := closestEncloser(qname, zoneName, rs)
	if err != nil {
		return err
	}
	if qtype == dns.TypeDS {
		// RFC 5155 section 8.6: DS for an opt-out insecure delegation.
		if optOut(cover) {
			return ErrOptOut
		}
		return noProof("next closer of %s not covered by an opt-out NSEC3", qname)
	}
	wc, _ := ce.Prepend("*")
	m, ok := nsec3Find(rs, zoneName, nsec3Matches, wc)
	if !ok {
		return noProof("no NSEC3 matches wildcard %s", wc)
	}
	ts := m.Data.(*dns.NSEC3).Types
	if hasType(ts, qtype) || hasType(ts, dns.TypeCNAME) {
		return noProof("wildcard %s has %s", wc, qtype)
	}
	return nil
}

// Describe renders denial records briefly for traces.
func Describe(rs []dns.RR) string {
	var parts []string
	for _, r := range rs {
		switch d := r.Data.(type) {
		case *dns.NSEC:
			parts = append(parts, fmt.Sprintf("NSEC %s -> %s", r.Name, d.Next))
		case *dns.NSEC3:
			parts = append(parts, fmt.Sprintf("NSEC3 %s -> %s", r.Name.Labels()[0], dns.Base32Hex(d.NextHashed)))
		}
	}
	return strings.Join(parts, "; ")
}
