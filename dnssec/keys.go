// Package dnssec signs zones and validates signed data following RFC 4033,
// 4034, 4035 and 5155: keys, RRSIGs, NSEC and NSEC3 chains, denial of
// existence proofs, and a key rollover timeline.
package dnssec

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Algorithm numbers (RFC 8624).
const (
	RSASHA256       uint8 = 8
	ECDSAP256SHA256 uint8 = 13
	ED25519         uint8 = 15
)

// DNSKEY flags.
const (
	FlagZone uint16 = 0x0100
	FlagSEP  uint16 = 0x0001
)

// Key is a DNSKEY with its private half.
type Key struct {
	RR     dns.RR
	signer crypto.Signer
}

// Tag is the key tag (RFC 4034 appendix B).
func (k *Key) Tag() uint16 { return KeyTag(k.RR.Data.(*dns.DNSKEY)) }

// Algorithm returns the key's algorithm number.
func (k *Key) Algorithm() uint8 { return k.RR.Data.(*dns.DNSKEY).Algorithm }

// IsKSK reports whether the SEP flag is set.
func (k *Key) IsKSK() bool { return k.RR.Data.(*dns.DNSKEY).Flags&FlagSEP != 0 }

// GenerateKey makes a new key for zone. For Ed25519 a 32-byte seed may be
// given to make the key reproducible; other algorithms draw from crypto/rand.
func GenerateKey(zone dns.Name, alg uint8, ksk bool, ttl uint32, seed []byte) (*Key, error) {
	var signer crypto.Signer
	var pub []byte
	switch alg {
	case ED25519:
		if seed == nil {
			seed = make([]byte, 32)
			if _, err := io.ReadFull(rand.Reader, seed); err != nil {
				return nil, err
			}
		}
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("dnssec: Ed25519 seed must be 32 bytes")
		}
		k := ed25519.NewKeyFromSeed(seed)
		signer, pub = k, slices.Clone(k.Public().(ed25519.PublicKey))
	case ECDSAP256SHA256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		b, err := k.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			return nil, err
		}
		signer, pub = k, b[1:]
	case RSASHA256:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		e := big.NewInt(int64(k.PublicKey.E)).Bytes()
		pub = append([]byte{byte(len(e))}, e...)
		pub = append(pub, k.PublicKey.N.Bytes()...)
		signer = k
	default:
		return nil, fmt.Errorf("dnssec: algorithm %d not supported", alg)
	}
	flags := FlagZone
	if ksk {
		flags |= FlagSEP
	}
	rr := dns.RR{Name: zone, Type: dns.TypeDNSKEY, Class: dns.ClassINET, TTL: ttl,
		Data: &dns.DNSKEY{Flags: flags, Protocol: 3, Algorithm: alg, PublicKey: pub}}
	return &Key{RR: rr, signer: signer}, nil
}

// KeyTag computes the RFC 4034 appendix B checksum.
func KeyTag(k *dns.DNSKEY) uint16 {
	w, _ := dns.PackRData(k, false)
	var ac uint32
	for i, b := range w {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16 & 0xFFFF
	return uint16(ac)
}

// MakeDS builds the DS record for a DNSKEY (digest 1 = SHA-1, 2 = SHA-256,
// 4 = SHA-384).
func MakeDS(key dns.RR, digestType uint8) (dns.RR, error) {
	k := key.Data.(*dns.DNSKEY)
	owner, err := canonicalName(key.Name)
	if err != nil {
		return dns.RR{}, err
	}
	rd, _ := dns.PackRData(k, false)
	data := append(owner, rd...)
	var sum []byte
	switch digestType {
	case 1:
		s := sha1.Sum(data)
		sum = s[:]
	case 2:
		s := sha256.Sum256(data)
		sum = s[:]
	case 4:
		s := sha512.Sum384(data)
		sum = s[:]
	default:
		return dns.RR{}, fmt.Errorf("dnssec: digest type %d not supported", digestType)
	}
	return dns.RR{Name: key.Name, Type: dns.TypeDS, Class: dns.ClassINET, TTL: key.TTL,
		Data: &dns.DS{KeyTag: KeyTag(k), Algorithm: k.Algorithm, DigestType: digestType, Digest: sum}}, nil
}

// DSMatches reports whether ds is the digest of key.
func DSMatches(ds *dns.DS, key dns.RR) bool {
	want, err := MakeDS(key, ds.DigestType)
	if err != nil {
		return false
	}
	w := want.Data.(*dns.DS)
	return w.KeyTag == ds.KeyTag && w.Algorithm == ds.Algorithm && string(w.Digest) == string(ds.Digest)
}

func canonicalName(n dns.Name) ([]byte, error) {
	var b []byte
	for _, l := range n.Lower().Labels() {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0), nil
}

// signedData builds the octets an RRSIG covers (RFC 4034 section 3.1.8.1):
// the RRSIG RDATA without the signature, then each RR in canonical form and
// canonical RDATA order, with the owner possibly replaced by its wildcard.
func signedData(rrset []dns.RR, sig *dns.RRSIG) ([]byte, error) {
	if len(rrset) == 0 {
		return nil, errors.New("dnssec: empty RRset")
	}
	s := *sig
	s.Signature = nil
	b, err := dns.PackRData(&s, true)
	if err != nil {
		return nil, err
	}
	owner := rrset[0].Name
	if l := owner.LabelCount(); int(sig.Labels) < l {
		owner, _ = owner.Suffix(int(sig.Labels)).Prepend("*")
	}
	on, err := canonicalName(owner)
	if err != nil {
		return nil, err
	}
	var rdatas [][]byte
	for _, r := range rrset {
		w, err := dns.PackRData(r.Data, true)
		if err != nil {
			return nil, err
		}
		rdatas = append(rdatas, w)
	}
	slices.SortFunc(rdatas, func(a, b []byte) int { return compareBytes(a, b) })
	rdatas = slices.CompactFunc(rdatas, func(a, b []byte) bool { return string(a) == string(b) })
	for _, rd := range rdatas {
		b = append(b, on...)
		b = binary.BigEndian.AppendUint16(b, uint16(rrset[0].Type))
		b = binary.BigEndian.AppendUint16(b, uint16(rrset[0].Class))
		b = binary.BigEndian.AppendUint32(b, sig.OrigTTL)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
		b = append(b, rd...)
	}
	return b, nil
}

func compareBytes(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	return len(a) - len(b)
}

// Sign produces the RRSIG for rrset with key, valid from inception to
// expiration (seconds since the epoch, serial arithmetic applies).
func Sign(rrset []dns.RR, key *Key, inception, expiration uint32) (dns.RR, error) {
	if len(rrset) == 0 {
		return dns.RR{}, errors.New("dnssec: empty RRset")
	}
	owner := rrset[0].Name
	labels := owner.LabelCount()
	if owner.IsWildcard() {
		labels--
	}
	sig := &dns.RRSIG{TypeCovered: rrset[0].Type, Algorithm: key.Algorithm(), Labels: uint8(labels),
		OrigTTL: rrset[0].TTL, Expiration: expiration, Inception: inception, KeyTag: key.Tag(), Signer: key.RR.Name}
	data, err := signedData(rrset, sig)
	if err != nil {
		return dns.RR{}, err
	}
	switch key.Algorithm() {
	case ED25519:
		sig.Signature, err = key.signer.Sign(nil, data, crypto.Hash(0))
	case ECDSAP256SHA256:
		h := sha256.Sum256(data)
		k := key.signer.(*ecdsa.PrivateKey)
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, h[:])
		if err == nil {
			sig.Signature = make([]byte, 64)
			r.FillBytes(sig.Signature[:32])
			s.FillBytes(sig.Signature[32:])
		}
	case RSASHA256:
		h := sha256.Sum256(data)
		sig.Signature, err = rsa.SignPKCS1v15(nil, key.signer.(*rsa.PrivateKey), crypto.SHA256, h[:])
	}
	if err != nil {
		return dns.RR{}, err
	}
	return dns.RR{Name: owner, Type: dns.TypeRRSIG, Class: rrset[0].Class, TTL: rrset[0].TTL, Data: sig}, nil
}

// Errors explaining why a signature did not verify.
var (
	ErrExpired      = errors.New("signature expired")
	ErrNotYetValid  = errors.New("signature not yet valid")
	ErrBadSignature = errors.New("signature does not verify")
	ErrNoKey        = errors.New("no DNSKEY matches the signature")
	ErrAlgorithm    = errors.New("unsupported algorithm")
	ErrLabels       = errors.New("RRSIG labels field exceeds owner labels")
)

// serialLess is RFC 1982 comparison for 32-bit times.
func serialLess(a, b uint32) bool { return a != b && int32(b-a) > 0 }

// CheckTime reports whether now lies in the signature's validity window.
func CheckTime(sig *dns.RRSIG, now uint32) error {
	if serialLess(sig.Expiration, now) {
		return ErrExpired
	}
	if serialLess(now, sig.Inception) {
		return ErrNotYetValid
	}
	return nil
}

// Verify checks one RRSIG over rrset against one DNSKEY.
func Verify(rrset []dns.RR, sigRR dns.RR, key dns.RR, now uint32) error {
	sig := sigRR.Data.(*dns.RRSIG)
	k := key.Data.(*dns.DNSKEY)
	if k.Flags&FlagZone == 0 || k.Protocol != 3 || k.Algorithm != sig.Algorithm || KeyTag(k) != sig.KeyTag || !key.Name.Equal(sig.Signer) {
		return ErrNoKey
	}
	if int(sig.Labels) > rrset[0].Name.LabelCount() {
		return ErrLabels
	}
	if err := CheckTime(sig, now); err != nil {
		return err
	}
	data, err := signedData(rrset, sig)
	if err != nil {
		return err
	}
	switch k.Algorithm {
	case ED25519:
		if len(k.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(k.PublicKey, data, sig.Signature) {
			return ErrBadSignature
		}
	case ECDSAP256SHA256:
		if len(k.PublicKey) != 64 || len(sig.Signature) != 64 {
			return ErrBadSignature
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, k.PublicKey...))
		if err != nil {
			return ErrBadSignature
		}
		h := sha256.Sum256(data)
		r := new(big.Int).SetBytes(sig.Signature[:32])
		s := new(big.Int).SetBytes(sig.Signature[32:])
		if !ecdsa.Verify(pub, h[:], r, s) {
			return ErrBadSignature
		}
	case RSASHA256:
		pub, err := rsaPublic(k.PublicKey)
		if err != nil {
			return ErrBadSignature
		}
		h := sha256.Sum256(data)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig.Signature) != nil {
			return ErrBadSignature
		}
	default:
		return ErrAlgorithm
	}
	return nil
}

func rsaPublic(b []byte) (*rsa.PublicKey, error) {
	if len(b) < 3 {
		return nil, errors.New("short RSA key")
	}
	n, off := int(b[0]), 1
	if n == 0 {
		n, off = int(binary.BigEndian.Uint16(b[1:])), 3
	}
	if len(b) < off+n+1 || n > 4 {
		return nil, errors.New("bad RSA exponent")
	}
	e := new(big.Int).SetBytes(b[off : off+n])
	mod := new(big.Int).SetBytes(b[off+n:])
	if mod.BitLen() < 1024 || mod.BitLen() > 4096 {
		return nil, errors.New("RSA modulus size out of range")
	}
	return &rsa.PublicKey{N: mod, E: int(e.Int64())}, nil
}

// Supported reports whether an algorithm can be validated here.
func Supported(alg uint8) bool {
	return alg == RSASHA256 || alg == ECDSAP256SHA256 || alg == ED25519
}
