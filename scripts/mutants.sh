#!/bin/sh
# Planted-bug runs: each mutation breaks one rule on a scratch copy of the
# source; the named package's tests must then fail. Prints a table and
# exits non-zero if any mutant survives.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
work="${TMPDIR:-/tmp}/sounding-mutants.$$"
trap 'rm -rf "$work"' EXIT
survived=0
mutate() { # file, sed expression, package, description
  rm -rf "$work"; mkdir -p "$work"
  cp -R "$root/go.mod" "$root/dns" "$root/zone" "$root/auth" "$root/dnssec" "$root/resolver" "$root/lab" "$root/tsig" "$work/"
  sed "$2" "$root/$1" > "$work/$1"
  if cmp -s "$root/$1" "$work/$1"; then echo "NOT APPLIED  $4"; survived=1; return; fi
  if (cd "$work" && go test -short -count=1 "./$3" >/dev/null 2>&1); then
    echo "SURVIVED     $4"; survived=1
  else
    echo "killed       $4"
  fi
}
mutate dnssec/denial.go 's/return nsecCovers(rr, name) \&\& !rr.Data/return nsecCovers(rr, name) || false \&\& !rr.Data/' auth "NSEC denial ignores empty non-terminals"
mutate dnssec/denial.go 's/if hasType(ts, qtype) || hasType(ts, dns.TypeCNAME) {/if hasType(ts, qtype) {/' auth "NODATA forgets the CNAME bit"
mutate dnssec/denial.go 's/return compareBytes(o, h) < 0 \&\& compareBytes(h, n) < 0/return compareBytes(o, h) <= 0 \&\& compareBytes(h, n) < 0/' auth "NSEC3 cover includes its own owner"
mutate dnssec/keys.go 's/if serialLess(sig.Expiration, now) {/if false \&\& serialLess(sig.Expiration, now) {/' lab "expired signatures accepted"
mutate dnssec/keys.go 's/ac += ac >> 16 \& 0xFFFF/ac += ac >> 15 \& 0xFFFF/' dnssec "key tag carry wrong"
mutate auth/answer.go 's/wc, _ := ce.Prepend("\*")/wc, _ := qname.Prepend("*")/' auth "wildcard source taken from the query name"
mutate auth/answer.go 's/if z.IsDelegation(a) \&\& !(k == ql \&\& qtype == dns.TypeDS) {/if z.IsDelegation(a) {/' auth "DS at a cut answered as a referral"
mutate dns/rdata.go 's/if ptr >= limit {/if ptr >= len(msg) {/' dns "forward compression pointers allowed"
mutate resolver/query.go 's/string(m.Question\[0\].Name) == string(q.Question\[0\].Name)/m.Question[0].Name.Equal(q.Question[0].Name)/' lab "0x20 case not checked"
mutate resolver/query.go 's/(tcp || d.Port == port)/true/' lab "source port not checked"
mutate resolver/cache.go 's/if !now.Before(e.Expires) {/if false \&\& !now.Before(e.Expires) {/' lab "TTL never reaches zero"
exit $survived
