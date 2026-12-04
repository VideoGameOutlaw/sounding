package resolver

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// Explain turns a result into plain sentences answering "why did this
// resolve that way". names maps server addresses to host names.
func Explain(qname dns.Name, qtype dns.Type, res Result, names map[netip.Addr]string) []string {
	srv := func(a netip.Addr) string {
		if n, ok := names[a]; ok {
			return n + " (" + a.String() + ")"
		}
		return a.String()
	}
	var out []string
	for _, e := range res.Trace {
		at := fmt.Sprintf("%6.1f ms  ", float64(e.At.Microseconds())/1000)
		switch e.Kind {
		case "query":
			out = append(out, at+fmt.Sprintf("asked %s for %s %s (zone %s; %s)", srv(e.Server), e.QName, e.QType, e.Zone, e.Note))
		case "answer":
			out = append(out, at+fmt.Sprintf("  reply after %.1f ms: %s", float64(e.RTT.Microseconds())/1000, e.Note))
		case "referral":
			out = append(out, at+"  "+e.Note)
		case "timeout":
			out = append(out, at+fmt.Sprintf("  no reply from %s: %s; trying the next server", srv(e.Server), e.Note))
		case "spoof":
			out = append(out, at+"  ignored a forged datagram: "+e.Note)
		default:
			out = append(out, at+"  "+e.Kind+": "+e.Note)
		}
	}
	var why string
	switch {
	case res.Stale:
		why = "every server failed, so expired cached data was served (RFC 8767)"
	case res.Status == dnssec.Bogus:
		why = "validation failed: " + res.Reason
	case res.Rcode == dns.RcodeServFail:
		why = "resolution failed: " + res.Reason
	case res.Status == dnssec.Secure:
		why = "every link from the root trust anchor verified (" + res.Reason + ")"
	case res.Status == dnssec.Insecure:
		why = "the answer is unsigned, and a signed parent proved it should be (" + res.Reason + ")"
	default:
		why = res.Reason
	}
	var ans []string
	for _, a := range res.Answer {
		ans = append(ans, a.String())
	}
	summary := fmt.Sprintf("Result: %s for %s %s, %s, after %d queries. Why: %s.", res.Rcode, qname, qtype, res.Status, res.Queries, why)
	out = append(out, summary)
	if len(ans) > 0 {
		out = append(out, "Answer:\n  "+strings.Join(ans, "\n  "))
	}
	return out
}
