package auth

import (
	"testing"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// A wildcard expansion is only legitimate if the next closer name does not
// exist (RFC 4035 section 5.3.4). host1.example exists, so *.example cannot
// answer for x.host1.example: replaying a genuine expansion under that name,
// with a genuine NSEC that covers x.host1.example, must not validate.
func TestReplayedWildcardBelowExistingName(t *testing.T) {
	for _, p := range []*dnssec.NSEC3Params{nil, {Salt: []byte{0xAB}}} {
		z, keys := signTestZone(t, p)
		ask := func(name string, typ dns.Type) *dns.Msg {
			q := dns.NewQuery(1, dns.MustName(name), typ)
			q.SetEDNS(4096, true)
			return Answer(z, q, Options{})
		}
		target := dns.MustName("x.host1.example.")
		nx := ask(string(target), dns.TypeTXT)
		if nx.Rcode != dns.RcodeNXDomain {
			t.Fatalf("x.host1.example: %v, want NXDOMAIN", nx.Rcode)
		}
		if v := dnssec.ValidateResponse(nx, "example.", keys, testNow); v.Status != dnssec.Secure {
			t.Fatalf("genuine NXDOMAIN: %s (%s)", v.Status, v.Reason)
		}
		wild := ask("ghost.example.", dns.TypeTXT)
		forged := *wild
		forged.Question = []dns.Question{{Name: target, Type: dns.TypeTXT, Class: dns.ClassINET}}
		forged.Answer = nil
		for _, r := range wild.Answer {
			r.Name = target
			forged.Answer = append(forged.Answer, r)
		}
		// Keep the genuine denial records for the target and the wildcard proof.
		forged.Ns = append(append([]dns.RR{}, nx.Ns...), wild.Ns...)
		if v := dnssec.ValidateResponse(&forged, "example.", keys, testNow); v.Status == dnssec.Secure {
			t.Errorf("nsec3=%v: replayed wildcard answer for %s validated: %s", p != nil, target, v.Reason)
		}
		// The genuine expansion still validates.
		if v := dnssec.ValidateResponse(wild, "example.", keys, testNow); v.Status != dnssec.Secure {
			t.Errorf("nsec3=%v: genuine wildcard answer: %s (%s)", p != nil, v.Status, v.Reason)
		}
	}
}
