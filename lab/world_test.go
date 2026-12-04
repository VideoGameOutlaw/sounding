package lab

import (
	"testing"

	"github.com/VideoGameOutlaw/sounding/dns"
)

func outcome(rc dns.Rcode, status string) string {
	if rc == dns.RcodeServFail {
		return "servfail"
	}
	return status
}

func TestScenarios(t *testing.T) {
	w := NewWorld(1)
	for _, s := range w.Scenarios {
		r := w.Resolver(7)
		res := r.Resolve(s.QName, s.QType)
		got := outcome(res.Rcode, res.Status.String())
		if s.Expect == "bogus" && res.Rcode == dns.RcodeServFail && res.Status.String() == "bogus" {
			got = "bogus"
		}
		t.Logf("%-20s %-8s %-9s answers=%d queries=%d %s", s.Title, res.Rcode, res.Status, len(res.Answer), res.Queries, res.Reason)
		if got != s.Expect {
			t.Errorf("%s (%s %s): got %s %s (%s), want %s", s.Title, s.QName, s.QType, res.Rcode, res.Status, res.Reason, s.Expect)
			for _, e := range res.Trace {
				t.Logf("  %-9s %-16s %s %s %s", e.Kind, e.Zone, e.QName, e.QType, e.Note)
			}
		}
	}
}
