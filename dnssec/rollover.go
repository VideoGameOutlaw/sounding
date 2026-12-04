package dnssec

import (
	"fmt"
	"slices"
	"time"
)

// RolloverState is what the zone and its parent publish from At onwards.
type RolloverState struct {
	At       time.Duration
	Label    string
	DNSKEY   []string // published keys
	DataBy   []string // keys signing ordinary RRsets
	DNSKEYBy []string // keys signing the DNSKEY RRset
	DS       []string // keys the parent's DS records point at
}

// Rollover is a key rollover plan with the TTLs that govern caches.
type Rollover struct {
	Name                      string
	States                    []RolloverState
	DNSKEYTTL, DataTTL, DSTTL time.Duration
}

// Failure is a moment when some resolver, holding cached data no older
// than its TTL, cannot validate.
type Failure struct {
	At  time.Duration
	Why string
}

func (r Rollover) state(t time.Duration) RolloverState {
	s := r.States[0]
	for _, x := range r.States {
		if x.At <= t {
			s = x
		}
	}
	return s
}

func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func overlap(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// Check tries every combination of cache ages a resolver can hold at each
// moment (DNSKEY, DS and data each fetched at any time within their TTL)
// and reports the moments at which validation would fail. A plan is safe
// when the result is empty.
func (r Rollover) Check(step time.Duration) []Failure {
	end := r.States[len(r.States)-1].At + 2*max(r.DNSKEYTTL, r.DataTTL, r.DSTTL)
	var out []Failure
	ages := func(ttl time.Duration) []time.Duration {
		var a []time.Duration
		for d := time.Duration(0); d < ttl; d += step {
			a = append(a, d)
		}
		return append(a, ttl-time.Second)
	}
	for t := time.Duration(0); t <= end; t += step {
		var why string
	search:
		for _, ka := range ages(r.DNSKEYTTL) {
			keys := r.state(max(t-ka, 0))
			for _, da := range ages(r.DataTTL) {
				data := r.state(max(t-da, 0))
				if !overlap(data.DataBy, keys.DNSKEY) {
					why = fmt.Sprintf("data signed by %v, cached DNSKEY set %v (age %v/%v)", data.DataBy, keys.DNSKEY, da, ka)
					break search
				}
			}
			for _, sa := range ages(r.DSTTL) {
				ds := r.state(max(t-sa, 0))
				if !overlap(ds.DS, keys.DNSKEYBy) {
					why = fmt.Sprintf("cached DS for %v, DNSKEY set signed by %v (age %v/%v)", ds.DS, keys.DNSKEYBy, sa, ka)
					break search
				}
			}
		}
		if why != "" {
			out = append(out, Failure{At: t, Why: why})
		}
	}
	return out
}

// ZSKPrePublish is the RFC 6781 section 4.1.1.1 ZSK rollover.
func ZSKPrePublish(dnskeyTTL, dataTTL time.Duration) Rollover {
	t1 := 24 * time.Hour
	t2 := t1 + dnskeyTTL
	t3 := t2 + dataTTL
	return Rollover{Name: "ZSK pre-publish", DNSKEYTTL: dnskeyTTL, DataTTL: dataTTL, DSTTL: 24 * time.Hour, States: []RolloverState{
		{0, "steady: ZSK1 signs", []string{"KSK", "ZSK1"}, []string{"ZSK1"}, []string{"KSK"}, []string{"KSK"}},
		{t1, "publish ZSK2, not yet signing", []string{"KSK", "ZSK1", "ZSK2"}, []string{"ZSK1"}, []string{"KSK"}, []string{"KSK"}},
		{t2, "ZSK2 signs; ZSK1 still published", []string{"KSK", "ZSK1", "ZSK2"}, []string{"ZSK2"}, []string{"KSK"}, []string{"KSK"}},
		{t3, "remove ZSK1", []string{"KSK", "ZSK2"}, []string{"ZSK2"}, []string{"KSK"}, []string{"KSK"}},
	}}
}

// KSKDoubleSignature is the RFC 6781 section 4.1.2 double-signature KSK
// rollover, with the parent's DS switched in the middle.
func KSKDoubleSignature(dnskeyTTL, dsTTL time.Duration) Rollover {
	t1 := 24 * time.Hour
	t2 := t1 + dnskeyTTL
	t3 := t2 + dsTTL
	return Rollover{Name: "KSK double-signature", DNSKEYTTL: dnskeyTTL, DataTTL: time.Hour, DSTTL: dsTTL, States: []RolloverState{
		{0, "steady: KSK1 signs keys", []string{"KSK1", "ZSK"}, []string{"ZSK"}, []string{"KSK1"}, []string{"KSK1"}},
		{t1, "add KSK2, both sign the key set", []string{"KSK1", "KSK2", "ZSK"}, []string{"ZSK"}, []string{"KSK1", "KSK2"}, []string{"KSK1"}},
		{t2, "parent replaces DS with KSK2", []string{"KSK1", "KSK2", "ZSK"}, []string{"ZSK"}, []string{"KSK1", "KSK2"}, []string{"KSK2"}},
		{t3, "remove KSK1", []string{"KSK2", "ZSK"}, []string{"ZSK"}, []string{"KSK2"}, []string{"KSK2"}},
	}}
}

// NaiveSwap replaces the ZSK in one step: the mistake the other plans avoid.
func NaiveSwap(dnskeyTTL, dataTTL time.Duration) Rollover {
	return Rollover{Name: "naive ZSK swap", DNSKEYTTL: dnskeyTTL, DataTTL: dataTTL, DSTTL: 24 * time.Hour, States: []RolloverState{
		{0, "steady: ZSK1 signs", []string{"KSK", "ZSK1"}, []string{"ZSK1"}, []string{"KSK"}, []string{"KSK"}},
		{24 * time.Hour, "swap to ZSK2 at once", []string{"KSK", "ZSK2"}, []string{"ZSK2"}, []string{"KSK"}, []string{"KSK"}},
	}}
}
