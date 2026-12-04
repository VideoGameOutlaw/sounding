package zone

import (
	"testing"
	"testing/fstest"

	"github.com/VideoGameOutlaw/sounding/dns"
)

const sample = `$ORIGIN example.
$TTL 1h
@   IN SOA ns1 hostmaster (
        2026120301 ; serial
        2h 1h 2w 300 )
    NS  ns1
    NS  ns2.example.net.
ns1 300 A 192.0.2.53
    IN AAAA 2001:db8::53
txt TXT "a;b" "with \"quotes\"" plain
odd\.label TXT "dot inside a label"
gen TYPE65280 \# 3 abcdef
gen2 A \# 4 C0000201
*.wild MX 10 host
$INCLUDE sub.inc sub
after A 192.0.2.9
`

func TestParseSample(t *testing.T) {
	fsys := fstest.MapFS{"sub.inc": {Data: []byte("$ORIGIN deeper.sub.example.\nx A 192.0.2.7\n@ A 192.0.2.8\n")}}
	z, err := Parse(sample, "example.", fsys)
	if err != nil {
		t.Fatal(err)
	}
	soa, _ := z.SOA()
	s := soa.Data.(*dns.SOA)
	if s.Serial != 2026120301 || s.Refresh != 7200 || s.Expire != 1209600 || soa.TTL != 3600 || s.MName != "ns1.example." {
		t.Fatalf("SOA %v", soa)
	}
	if ns := z.RRset("example.", dns.TypeNS); len(ns) != 2 {
		t.Fatalf("NS %v", ns)
	}
	if a := z.RRset("ns1.example.", dns.TypeAAAA); len(a) != 1 || a[0].TTL != 3600 { // $TTL, not the previous record
		t.Fatalf("blank owner/last TTL: %v", a)
	}
	txt := z.RRset("txt.example.", dns.TypeTXT)[0].Data.(*dns.TXT).Txt
	if len(txt) != 3 || txt[0] != "a;b" || txt[1] != `with "quotes"` {
		t.Fatalf("TXT %q", txt)
	}
	if z.RRset(`odd\.label.example.`, dns.TypeTXT) == nil {
		t.Fatal("escaped dot owner missing")
	}
	if z.RRset("gen2.example.", dns.TypeA)[0].Data.(*dns.A).Addr.String() != "192.0.2.1" {
		t.Fatal("generic A")
	}
	// The include's own $ORIGIN applies inside it only.
	if z.RRset("x.deeper.sub.example.", dns.TypeA) == nil || z.RRset("deeper.sub.example.", dns.TypeA) == nil || z.RRset("after.example.", dns.TypeA) == nil {
		t.Fatal("$INCLUDE origin handling")
	}
	if !z.Exists("wild.example.") || z.Exists("nope.example.") || !z.Exists("sub.example.") {
		t.Fatal("empty non-terminals")
	}
	// Printing and re-reading gives the same zone.
	z2, err := Parse(z.String(), "example.", nil)
	if err != nil {
		t.Fatal(err)
	}
	if z2.String() != z.String() {
		t.Fatalf("print/parse round trip differs:\n%s\n%s", z, z2)
	}
}

func TestIncludeSandbox(t *testing.T) {
	fsys := fstest.MapFS{"a.inc": {Data: []byte("$INCLUDE a.inc\n")}}
	for _, src := range []string{
		"$INCLUDE ../../etc/passwd\n",
		"$INCLUDE /etc/passwd\n",
		"$INCLUDE a.inc\n", // includes itself forever
	} {
		if _, err := Parse("@ SOA a b 1 1 1 1 1\n"+src, "example.", fsys); err == nil {
			t.Errorf("%q accepted", src)
		}
	}
	if _, err := Parse("@ SOA a b 1 1 1 1 1\n$INCLUDE a.inc\n", "example.", nil); err == nil {
		t.Error("include without a file system accepted")
	}
}

func TestErrors(t *testing.T) {
	for _, src := range []string{
		"@ SOA a b 1 1 1 1 1\nx A 300.1.1.1\n",
		"@ SOA a b 1 1 1 1 1\nx A (192.0.2.1\n",
		"@ SOA a b 1 1 1 1 1\nx IN BOGUS foo\n",
		"@ SOA a b 1 1 1 1 1\nx TXT \"unterminated\n",
		"@ SOA a b 1 1 1 1 1\nout.of.zone. A 192.0.2.1\n",
		"x A 192.0.2.1\n", // no SOA
	} {
		if _, err := Parse(src, "example.", nil); err == nil {
			t.Errorf("accepted %q", src)
		}
	}
}

func TestTTLUnits(t *testing.T) {
	for s, want := range map[string]uint32{"300": 300, "1h30m": 5400, "2W": 1209600, "1d1s": 86401} {
		if got, err := ParseTTL(s); err != nil || got != want {
			t.Errorf("%s: %d %v", s, got, err)
		}
	}
	for _, s := range []string{"1x", "h", "5h3"} {
		if _, err := ParseTTL(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample)
	f.Add("@ SOA a b 1 1 1 1 1\n( x ) A 1.2.3.4\n")
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 1<<16 {
			return
		}
		z, err := Parse(src, "example.", fstest.MapFS{"i": {Data: []byte(src)}})
		if err != nil {
			return
		}
		z2, err := Parse(z.String(), "example.", nil)
		if err != nil {
			t.Fatalf("printed zone does not parse: %v\n%s", err, z)
		}
		if z2.String() != z.String() {
			t.Fatalf("print/parse not stable")
		}
	})
}
