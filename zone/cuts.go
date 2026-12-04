package zone

import "github.com/VideoGameOutlaw/sounding/dns"

// Cut returns the topmost delegation point (a non-apex name owning NS) at
// or above name. Data below a cut is not authoritative: it is glue or
// occluded.
func (z *Zone) Cut(name dns.Name) (dns.Name, bool) {
	if !name.IsSubdomainOf(z.Origin) {
		return "", false
	}
	nl, ol := name.LabelCount(), z.Origin.LabelCount()
	for k := ol + 1; k <= nl; k++ {
		a := name.Suffix(k)
		if len(z.RRset(a, dns.TypeNS)) > 0 {
			return a, true
		}
	}
	return "", false
}

// Authoritative reports whether data at name belongs to this zone: inside
// it and not at or below a delegation (the cut's own DS and NSEC records
// are authoritative and are handled by callers).
func (z *Zone) Authoritative(name dns.Name) bool {
	_, below := z.Cut(name)
	return name.IsSubdomainOf(z.Origin) && !below
}

// IsDelegation reports whether name is a delegation point of this zone.
func (z *Zone) IsDelegation(name dns.Name) bool {
	return !name.Equal(z.Origin) && len(z.RRset(name, dns.TypeNS)) > 0
}
