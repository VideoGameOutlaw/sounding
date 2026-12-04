package dnssec

import (
	"testing"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// RFC 5155 appendix A: hashes with salt aabbccdd and 12 iterations.
func TestNSEC3HashVectors(t *testing.T) {
	for name, want := range map[string]string{
		"example.":     "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example.":   "35mthgpgcu1qg68fab165klnsnk3dpvl",
		"ns1.example.": "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
		"*.w.example.": "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
		"xx.example.":  "t644ebqk9bibcna874givr6joj62mlhv",
	} {
		if got := dns.Base32Hex(HashName(dns.MustName(name), 12, []byte{0xaa, 0xbb, 0xcc, 0xdd})); got != want {
			t.Errorf("%s: %s want %s", name, got, want)
		}
	}
}

// RFC 4034 appendix B / section 5.4 example: the DNSKEY of the example
// zone in RFC 4035 appendix A has key tag 9465 (ZSK); checked through the
// DS digest example of RFC 4034 section 5.4.
func TestKeyTagAndDS(t *testing.T) {
	k := dns.MustRR("dskey.example.com.", 86400, dns.TypeDNSKEY, `256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==`)
	if got := KeyTag(k.Data.(*dns.DNSKEY)); got != 60485 {
		t.Fatalf("key tag %d, want 60485", got)
	}
	ds, _ := MakeDS(k, 1)
	if got := dns.RDataString(ds.Data); got != "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118" {
		t.Fatalf("DS %s", got)
	}
}

func TestAlgorithmsSignAndVerify(t *testing.T) {
	now := uint32(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC).Unix())
	set := []dns.RR{dns.MustRR("www.example.", 300, dns.TypeA, "192.0.2.1"), dns.MustRR("WWW.example.", 300, dns.TypeA, "192.0.2.2")}
	for _, alg := range []uint8{ED25519, ECDSAP256SHA256, RSASHA256} {
		k, err := GenerateKey("example.", alg, false, 3600, nil)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(set, k, now-10, now+10)
		if err != nil {
			t.Fatal(err)
		}
		// Owner case and record order must not matter (canonical form).
		rev := []dns.RR{set[1], set[0]}
		if err := Verify(rev, sig, k.RR, now); err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if err := Verify(set, sig, k.RR, now+100); err != ErrExpired {
			t.Fatalf("alg %d expiry: %v", alg, err)
		}
		bad := []dns.RR{set[0], dns.MustRR("www.example.", 300, dns.TypeA, "192.0.2.3")}
		if err := Verify(bad, sig, k.RR, now); err != ErrBadSignature {
			t.Fatalf("alg %d tamper: %v", alg, err)
		}
	}
}

func TestRolloverPlans(t *testing.T) {
	if f := ZSKPrePublish(time.Hour, 2*time.Hour).Check(15 * time.Minute); len(f) != 0 {
		t.Fatalf("pre-publish unsafe at %v: %s", f[0].At, f[0].Why)
	}
	if f := KSKDoubleSignature(time.Hour, 24*time.Hour).Check(15 * time.Minute); len(f) != 0 {
		t.Fatalf("double-signature unsafe at %v: %s", f[0].At, f[0].Why)
	}
	if f := NaiveSwap(time.Hour, 2*time.Hour).Check(15 * time.Minute); len(f) == 0 {
		t.Fatal("naive swap reported safe")
	}
	// Cutting the pre-publish wait short of the DNSKEY TTL breaks it.
	p := ZSKPrePublish(time.Hour, 2*time.Hour)
	p.States[2].At = p.States[1].At + 30*time.Minute
	if f := p.Check(15 * time.Minute); len(f) == 0 {
		t.Fatal("too-short pre-publish reported safe")
	}
}
