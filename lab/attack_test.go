package lab

import "testing"

// With only a random 16-bit ID, 300 forged answers per race win about
// 300/65536 of races; random ports and 0x20 push the odds below 1e-9.
func TestKaminskyDefences(t *testing.T) {
	races := 2000
	if testing.Short() {
		races = 600
	}
	idOnly := Kaminsky(Defences{}, races, 300, 1)
	t.Log(idOnly)
	expect := float64(races) * idOnly.Theory
	if idOnly.Won == 0 || float64(idOnly.Won) > 3*expect+5 {
		t.Fatalf("ID-only campaign won %d races, expected about %.1f", idOnly.Won, expect)
	}
	for _, d := range []Defences{{Case0x20: true}, {RandomPorts: true}, {RandomPorts: true, Case0x20: true}} {
		n := races
		if d.Case0x20 && !d.RandomPorts {
			n = 2000 // 0x20 alone: ~9 wins expected if the case were not checked
		}
		r := Kaminsky(d, n, 300, 1)
		t.Log(r)
		if r.Won != 0 {
			t.Fatalf("%s: attacker won %d races", d, r.Won)
		}
		if r.Rejected != r.Forged {
			t.Fatalf("%s: %d forged, %d rejected", d, r.Forged, r.Rejected)
		}
	}
}
