// Command sounding serves zones, queries servers like dig, and runs the
// simulated DNS lab.
package main

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
	"github.com/VideoGameOutlaw/sounding/lab"
	"github.com/VideoGameOutlaw/sounding/resolver"
	"github.com/VideoGameOutlaw/sounding/serve"
	"github.com/VideoGameOutlaw/sounding/zone"
)

const usage = `sounding: a DNS toolkit for study

  sounding serve  -zone FILE -origin NAME [-udp ADDR] [-tcp ADDR] [-tls ADDR] [-https ADDR] [-tsig NAME:SECRET] [-rrl N]
  sounding dig    [-net udp|tcp|tls|https] [-do] [-insecure] @ADDR NAME [TYPE]
  sounding sign   -zone FILE -origin NAME [-nsec3] [-optout]
  sounding lab    [-list] [-explain] [-off-0x20] [-no-qmin] NAME [TYPE]
  sounding attack [-races N] [-guesses K]
  sounding rollover
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "dig":
		err = cmdDig(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "lab":
		err = cmdLab(os.Args[2:])
	case "attack":
		err = cmdAttack(os.Args[2:])
	case "rollover":
		cmdRollover()
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sounding:", err)
		os.Exit(1)
	}
}

func loadZone(file, origin string) (*zone.Zone, error) {
	o, err := dns.ParseName(origin, dns.Root)
	if err != nil {
		return nil, err
	}
	// $INCLUDE is confined to the zone file's directory.
	return zone.ParseFile(os.DirFS(filepath.Dir(file)), filepath.Base(file), o)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	file := fs.String("zone", "", "zone file")
	origin := fs.String("origin", "", "zone origin")
	udp := fs.String("udp", "127.0.0.1:5353", "UDP address")
	tcp := fs.String("tcp", "127.0.0.1:5353", "TCP address")
	dot := fs.String("tls", "", "DNS over TLS address (self-signed test certificate)")
	doh := fs.String("https", "", "DNS over HTTPS address (self-signed test certificate)")
	key := fs.String("tsig", "", "NAME:SECRET enabling signed UPDATE and transfers")
	rrl := fs.Float64("rrl", 0, "responses per second per client network (0 = off)")
	_ = fs.Parse(args)
	z, err := loadZone(*file, *origin)
	if err != nil {
		return err
	}
	s := auth.NewServer(z)
	s.CookieSecret = make([]byte, 16)
	_, _ = crand.Read(s.CookieSecret)
	if *key != "" {
		n, sec, ok := strings.Cut(*key, ":")
		if !ok {
			return fmt.Errorf("-tsig wants NAME:SECRET")
		}
		s.TSIGKeys = map[dns.Name][]byte{dns.MustName(n): []byte(sec)}
	}
	if *rrl > 0 {
		s.RRL = auth.NewRateLimiter(*rrl)
	}
	cfg := serve.Config{UDP: *udp, TCP: *tcp, TLS: *dot, HTTPS: *doh}
	if *dot != "" || *doh != "" {
		cert, _, err := serve.TestCA()
		if err != nil {
			return err
		}
		cfg.Cert = cert
	}
	l, err := serve.Start(s, cfg)
	if err != nil {
		return err
	}
	defer l.Close()
	for k, v := range l.Addrs() {
		fmt.Printf("serving %s on %s/%s\n", z.Origin, k, v)
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	<-ch
	return nil
}

func cmdDig(args []string) error {
	fs := flag.NewFlagSet("dig", flag.ExitOnError)
	nw := fs.String("net", "udp", "udp, tcp, tls or https")
	do := fs.Bool("do", false, "set the DNSSEC OK bit")
	insecure := fs.Bool("insecure", false, "skip certificate checks (for the self-signed test server)")
	_ = fs.Parse(args)
	rest := fs.Args()
	server := "127.0.0.1:5353"
	if len(rest) > 0 && strings.HasPrefix(rest[0], "@") {
		server, rest = rest[0][1:], rest[1:]
	}
	if len(rest) == 0 {
		return fmt.Errorf("dig needs a name")
	}
	name, err := dns.ParseName(rest[0], dns.Root)
	if err != nil {
		return err
	}
	t := dns.TypeA
	if len(rest) > 1 {
		var ok bool
		if t, ok = dns.ParseType(rest[1]); !ok {
			return fmt.Errorf("unknown type %s", rest[1])
		}
	}
	q := dns.NewQuery(uint16(mrand.Uint32()), name, t)
	q.SetEDNS(1232, *do)
	b, err := q.Pack()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	out, err := serve.Exchange(ctx, *nw, server, b, &tls.Config{InsecureSkipVerify: *insecure, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	for _, o := range out {
		var m dns.Msg
		if err := m.Unpack(o); err != nil {
			return err
		}
		fmt.Print(m.String())
	}
	fmt.Printf(";; %s over %s in %v, %d message(s)\n", server, *nw, time.Since(start).Round(time.Microsecond), len(out))
	return nil
}

var mrand = rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 1))

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	file := fs.String("zone", "", "zone file")
	origin := fs.String("origin", "", "zone origin")
	n3 := fs.Bool("nsec3", false, "use NSEC3")
	optout := fs.Bool("optout", false, "NSEC3 opt-out")
	_ = fs.Parse(args)
	z, err := loadZone(*file, *origin)
	if err != nil {
		return err
	}
	ksk, err := dnssec.GenerateKey(z.Origin, dnssec.ECDSAP256SHA256, true, 3600, nil)
	if err != nil {
		return err
	}
	zsk, err := dnssec.GenerateKey(z.Origin, dnssec.ED25519, false, 3600, nil)
	if err != nil {
		return err
	}
	now := uint32(time.Now().Unix())
	opt := dnssec.SignOptions{Keys: []*dnssec.Key{ksk, zsk}, Inception: now - 3600, Expiration: now + 30*86400}
	if *n3 || *optout {
		opt.NSEC3 = &dnssec.NSEC3Params{OptOut: *optout}
	}
	s, err := dnssec.SignZone(z, opt)
	if err != nil {
		return err
	}
	ds, _ := dnssec.MakeDS(ksk.RR, 2)
	fmt.Printf("; DS for the parent:\n; %s\n", ds)
	return s.Write(os.Stdout)
}

func cmdLab(args []string) error {
	fs := flag.NewFlagSet("lab", flag.ExitOnError)
	list := fs.Bool("list", false, "list prepared scenarios")
	explain := fs.Bool("explain", true, "print the step-by-step explanation")
	no0x20 := fs.Bool("off-0x20", false, "disable 0x20 case randomisation")
	noQmin := fs.Bool("no-qmin", false, "disable QNAME minimisation")
	_ = fs.Parse(args)
	w := lab.NewWorld(1)
	if *list || fs.NArg() == 0 {
		for _, s := range w.Scenarios {
			fmt.Printf("%-22s %-24s %-5s expect %-9s %s\n", s.Title, s.QName, s.QType, s.Expect, s.About)
		}
		return nil
	}
	name, err := dns.ParseName(fs.Arg(0), dns.Root)
	if err != nil {
		return err
	}
	t := dns.TypeA
	if fs.NArg() > 1 {
		t, _ = dns.ParseType(fs.Arg(1))
	}
	r := w.Resolver(1)
	r.Opt.Randomise0x20 = !*no0x20
	r.Opt.QNameMinimisation = !*noQmin
	res := r.Resolve(name, t)
	lines := resolver.Explain(name, t, res, w.Net.Names())
	if !*explain {
		lines = lines[len(lines)-1:]
	}
	fmt.Println(strings.Join(lines, "\n"))
	fmt.Println("Chain of trust:")
	for _, l := range res.Chain {
		fmt.Printf("  %-16s %-13s DS %v keys %v %s\n", l.Zone, l.Status, l.DSTags, l.KeyTags, l.Reason)
	}
	return nil
}

func cmdAttack(args []string) error {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	races := fs.Int("races", 2000, "races to run")
	guesses := fs.Int("guesses", 300, "forged answers per race")
	_ = fs.Parse(args)
	for _, d := range []lab.Defences{{}, {RandomPorts: true}, {RandomPorts: true, Case0x20: true}} {
		fmt.Println(lab.Kaminsky(d, *races, *guesses, 1))
	}
	return nil
}

func cmdRollover() {
	for _, r := range []dnssec.Rollover{dnssec.ZSKPrePublish(time.Hour, 2*time.Hour), dnssec.KSKDoubleSignature(time.Hour, 24*time.Hour), dnssec.NaiveSwap(time.Hour, 2*time.Hour)} {
		fmt.Printf("%s (DNSKEY TTL %v, data TTL %v, DS TTL %v)\n", r.Name, r.DNSKEYTTL, r.DataTTL, r.DSTTL)
		for _, s := range r.States {
			fmt.Printf("  +%-8v %-36s DNSKEY %v, data by %v, keys by %v, DS %v\n", s.At, s.Label, s.DNSKEY, s.DataBy, s.DNSKEYBy, s.DS)
		}
		f := r.Check(15 * time.Minute)
		if len(f) == 0 {
			fmt.Println("  safe: every cache combination validates")
		} else {
			fmt.Printf("  UNSAFE for %v starting at +%v: %s\n", time.Duration(len(f))*15*time.Minute, f[0].At, f[0].Why)
		}
	}
}
