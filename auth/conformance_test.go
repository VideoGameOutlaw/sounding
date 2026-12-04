package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
	"github.com/VideoGameOutlaw/sounding/zone"
)

// The example zone of RFC 4592 section 2.2.1, extended with a DNAME, a
// CNAME chain, a glued delegation and a signed delegation.
const rfc4592 = `$ORIGIN example.
$TTL 3600
@ SOA ns.example.com. hostmaster.example. 1 3600 600 86400 300
  NS ns.example.com.
  NS ns.example.net.
*.example. TXT "this is a wildcard"
*.example. MX 10 host1.example.
sub.*.example. TXT "this is not a wildcard"
host1.example. A 192.0.2.1
_ssh._tcp.host1.example. SRV 0 0 22 host1.example.
_ssh._tcp.host2.example. SRV 0 0 22 host2.example.
subdel.example. NS ns.example.com.
subdel.example. NS ns.example.net.
glued NS ns.glued
ns.glued A 192.0.2.53
secure NS ns.example.net.
secure DS 1 13 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE0A9A9E8E5B7A3F6B3C3A2B1C
dn DNAME target.example.
www.target A 192.0.2.80
alias CNAME www.target
loop1 CNAME loop2
loop2 CNAME loop1
`

// Expected outcomes, written from the RFC 4592, 1034, 6672 and 4035 text.
var conformance = []struct {
	name, qname string
	qtype       dns.Type
	rcode       dns.Rcode
	aa          bool
	answer      string // answer section owner/type pairs
	ns          string // authority section types
}{
	{"4592: wildcard matches host3 MX", "host3.example.", dns.TypeMX, 0, true, "host3.example./MX", ""},
	{"4592: wildcard has no A: NODATA", "host3.example.", dns.TypeA, 0, true, "", "SOA"},
	{"4592: two labels below the wildcard", "foo.bar.example.", dns.TypeTXT, 0, true, "foo.bar.example./TXT", ""},
	{"4592: existing name blocks wildcard", "host1.example.", dns.TypeMX, 0, true, "", "SOA"},
	{"4592: sub.* is not a wildcard owner", "sub.*.example.", dns.TypeMX, 0, true, "", "SOA"},
	{"4592: empty non-terminal _tcp blocks", "_telnet._tcp.host1.example.", dns.TypeSRV, dns.RcodeNXDomain, true, "", "SOA"},
	{"4592: delegation, not wildcard", "host.subdel.example.", dns.TypeA, 0, false, "", "NS NS"},
	{"4592: closest encloser *.example", "ghost.*.example.", dns.TypeMX, dns.RcodeNXDomain, true, "", "SOA"},
	{"4592: literal * query", "*.example.", dns.TypeMX, 0, true, "*.example./MX", ""},
	{"1034: empty non-terminal is NODATA", "_tcp.host2.example.", dns.TypeA, 0, true, "", "SOA"},
	{"1034: plain NXDOMAIN", "nope.host1.example.", dns.TypeA, dns.RcodeNXDomain, true, "", "SOA"},
	{"1034: glue is not authoritative data", "ns.glued.example.", dns.TypeA, 0, false, "", "NS"},
	{"1034: CNAME chased inside the zone", "alias.example.", dns.TypeA, 0, true, "alias.example./CNAME www.target.example./A", ""},
	{"1034: CNAME query returns the CNAME", "alias.example.", dns.TypeCNAME, 0, true, "alias.example./CNAME", ""},
	{"1034: CNAME loop stops", "loop1.example.", dns.TypeA, 0, true, "loop1.example./CNAME loop2.example./CNAME", ""},
	{"6672: DNAME rewrites names below", "www.dn.example.", dns.TypeA, 0, true, "dn.example./DNAME www.dn.example./CNAME www.target.example./A", ""},
	{"6672: owner itself is not redirected", "dn.example.", dns.TypeA, 0, true, "", "SOA"},
	{"6672: DNAME query at owner", "dn.example.", dns.TypeDNAME, 0, true, "dn.example./DNAME", ""},
	{"6672: rewritten name missing", "x.y.dn.example.", dns.TypeA, dns.RcodeNXDomain, true, "dn.example./DNAME x.y.dn.example./CNAME", "SOA"},
	{"4035: DS at a cut answered by parent", "secure.example.", dns.TypeDS, 0, true, "secure.example./DS", ""},
	{"4035: DS absent at a cut is NODATA", "subdel.example.", dns.TypeDS, 0, true, "", "SOA"},
	{"4035: other types at a cut refer", "secure.example.", dns.TypeA, 0, false, "", "NS"},
}

func loadRFC4592(t testing.TB) *zone.Zone {
	z, err := zone.Parse(rfc4592, "example.", nil)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func summary(rs []dns.RR, withName bool) string {
	var p []string
	for _, r := range rs {
		if r.Type == dns.TypeRRSIG || r.Type == dns.TypeNSEC || r.Type == dns.TypeNSEC3 || r.Type == dns.TypeDS && !withName {
			continue
		}
		if withName {
			p = append(p, string(r.Name)+"/"+r.Type.String())
		} else {
			p = append(p, r.Type.String())
		}
	}
	return strings.Join(p, " ")
}

func TestConformance(t *testing.T) {
	z := loadRFC4592(t)
	for _, c := range conformance {
		resp := Answer(z, dns.NewQuery(1, dns.MustName(c.qname), c.qtype), Options{})
		if resp.Rcode != c.rcode || resp.Authoritative != c.aa {
			t.Errorf("%s: rcode %s aa %v, want %s %v", c.name, resp.Rcode, resp.Authoritative, c.rcode, c.aa)
		}
		if got := summary(resp.Answer, true); got != c.answer {
			t.Errorf("%s: answer %q want %q", c.name, got, c.answer)
		}
		if got := summary(resp.Ns, false); got != c.ns {
			t.Errorf("%s: authority %q want %q", c.name, got, c.ns)
		}
	}
	// Glue for an in-zone name server rides in the additional section.
	r := Answer(z, dns.NewQuery(1, "a.glued.example.", dns.TypeA), Options{})
	if len(r.Extra) != 2 || r.Extra[1].Type != dns.TypeA || r.OPT() == nil { // OPT + glue
		t.Fatalf("glue missing: %v", r)
	}
	// Negative answers carry the SOA with TTL min(TTL, MINIMUM) (RFC 2308).
	r = Answer(z, dns.NewQuery(1, "nope.example.", dns.TypeA), Options{})
	if r.Ns[0].TTL != 300 {
		t.Fatalf("negative TTL %d", r.Ns[0].TTL)
	}
}

func TestDNAMETooLong(t *testing.T) {
	long := strings.Repeat("a", 60)
	src := "@ SOA ns hm 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\nd DNAME " + strings.Repeat(long+".", 3) + "example.\n"
	z, err := zone.Parse(src, "example.", nil)
	if err != nil {
		t.Fatal(err)
	}
	q := dns.MustName(long + "." + long + ".d.example.")
	r := Answer(z, dns.NewQuery(1, q, dns.TypeA), Options{})
	if r.Rcode != dns.RcodeYXDomain {
		t.Fatalf("got %s, want YXDOMAIN (RFC 6672 section 2.2)", r.Rcode)
	}
}

// signTestZone signs the RFC 4592 zone with NSEC or NSEC3.
func signTestZone(t testing.TB, n3 *dnssec.NSEC3Params) (*zone.Zone, []dns.RR) {
	z := loadRFC4592(t)
	ksk, _ := dnssec.GenerateKey("example.", dnssec.ED25519, true, 3600, make([]byte, 32))
	zsk, err := dnssec.GenerateKey("example.", dnssec.ECDSAP256SHA256, false, 3600, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := uint32(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Unix())
	s, err := dnssec.SignZone(z, dnssec.SignOptions{Keys: []*Key{ksk, zsk}, Inception: now - 3600, Expiration: now + 30*86400, NSEC3: n3})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.RRset("example.", dns.TypeDNSKEY)
}

type Key = dnssec.Key

// In an opt-out chain the covering NSEC3 of a next closer name may hide an
// unsigned delegation, so proofs that rest on it are insecure (RFC 5155
// section 9.2): NXDOMAIN answers and wildcard expansions.
var optOutInsecure = map[string]bool{
	"4592: wildcard matches host3 MX":      true,
	"4592: two labels below the wildcard":  true,
	"4592: empty non-terminal _tcp blocks": true,
	"4592: closest encloser *.example":     true,
	"1034: plain NXDOMAIN":                 true,
	"6672: rewritten name missing":         true,
}

var testNow = uint32(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC).Unix())

// Every conformance query, signed three ways, must validate as secure, and
// removing any single NSEC/NSEC3 or RRSIG from the response must stop it
// validating as secure.
func TestSignedConformance(t *testing.T) {
	for _, mode := range []struct {
		name string
		p    *dnssec.NSEC3Params
	}{{"NSEC", nil}, {"NSEC3", &dnssec.NSEC3Params{Iterations: 0, Salt: []byte{0xAB}}}, {"NSEC3 opt-out", &dnssec.NSEC3Params{OptOut: true}}} {
		z, keys := signTestZone(t, mode.p)
		for _, c := range conformance {
			q := dns.NewQuery(1, dns.MustName(c.qname), c.qtype)
			q.SetEDNS(4096, true)
			resp := Answer(z, q, Options{})
			res := dnssec.ValidateResponse(resp, "example.", keys, testNow)
			want := dnssec.Secure
			// Opt-out: subdel. is an unsigned delegation without its own
			// NSEC3, so proofs touching it can only be insecure.
			if mode.p != nil && mode.p.OptOut && (strings.Contains(c.qname, "subdel") || optOutInsecure[c.name]) {
				want = dnssec.Insecure
			}
			if c.name == "4592: delegation, not wildcard" || c.name == "4035: other types at a cut refer" {
				if c.qname == "secure.example." {
					want = dnssec.Secure
				} else {
					want = dnssec.Insecure
				}
			}
			if c.name == "1034: glue is not authoritative data" {
				want = dnssec.Insecure // referral to the unsigned glued. child
			}
			if res.Status != want {
				t.Errorf("%s %s: %s (%s), want %s\n%s", mode.name, c.name, res.Status, res.Reason, want, resp)
				continue
			}
			// Tampering: drop each DNSSEC record in turn.
			for i, r := range resp.Ns {
				if r.Type != dns.TypeNSEC && r.Type != dns.TypeNSEC3 && r.Type != dns.TypeRRSIG {
					continue
				}
				m := *resp
				m.Ns = append(append([]dns.RR{}, resp.Ns[:i]...), resp.Ns[i+1:]...)
				if got := dnssec.ValidateResponse(&m, "example.", keys, testNow); got.Status == dnssec.Secure && want == dnssec.Secure && !redundant(resp.Ns, i) {
					t.Errorf("%s %s: still secure without %s", mode.name, c.name, r)
				}
			}
		}
	}
}

// A CNAME owner has no other data, but NODATA must not be provable from
// its NSEC: the bitmap's CNAME bit says "follow the alias" (RFC 4035 3.1.3).
func TestNoNODATAFromCNAMEOwner(t *testing.T) {
	for _, p := range []*dnssec.NSEC3Params{nil, {}} {
		z, keys := signTestZone(t, p)
		q := dns.NewQuery(1, "alias.example.", dns.TypeA)
		q.SetEDNS(4096, true)
		m := *Answer(z, q, Options{})
		m.Answer = nil
		owner := dns.Name("alias.example.")
		var proof []dns.RR
		for _, rr := range z.Records() {
			if (rr.Type == dns.TypeNSEC || rr.Type == dns.TypeNSEC3 || rr.Type == dns.TypeRRSIG) && (rr.Name.Equal(owner) || p != nil && rr.Name.Equal(dnssec.HashedOwner(owner, "example.", 0, nil))) {
				if rr.Type != dns.TypeRRSIG || rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeNSEC || rr.Data.(*dns.RRSIG).TypeCovered == dns.TypeNSEC3 {
					proof = append(proof, rr)
				}
			}
		}
		if len(proof) < 2 {
			t.Fatalf("no proof records found")
		}
		m.Ns = append(append(z.RRset("example.", dns.TypeSOA), sigs(z, "example.", dns.TypeSOA)...), proof...)
		if v := dnssec.ValidateResponse(&m, "example.", keys, testNow); v.Status == dnssec.Secure {
			t.Fatalf("NODATA for a CNAME owner accepted (nsec3=%v)", p != nil)
		}
	}
}

func sigs(z *zone.Zone, n dns.Name, t dns.Type) []dns.RR {
	var out []dns.RR
	for _, s := range z.RRset(n, dns.TypeRRSIG) {
		if s.Data.(*dns.RRSIG).TypeCovered == t {
			out = append(out, s)
		}
	}
	return out
}

// redundant reports whether record i appears twice (dedupe makes this rare,
// but an RRSIG by a second key is a legitimate duplicate proof).
func redundant(rs []dns.RR, i int) bool {
	if rs[i].Type != dns.TypeRRSIG {
		return false
	}
	c := rs[i].Data.(*dns.RRSIG).TypeCovered
	n := 0
	for _, r := range rs {
		if r.Type == dns.TypeRRSIG && r.Name.Equal(rs[i].Name) && r.Data.(*dns.RRSIG).TypeCovered == c {
			n++
		}
	}
	return n > 1
}
