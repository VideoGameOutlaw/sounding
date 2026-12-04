package serve

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// TestCA makes a throwaway certificate authority and a server certificate
// for 127.0.0.1 and localhost. It returns the server certificate and a
// client TLS config that trusts only this CA. For local testing only.
func TestCA() (*tls.Certificate, *tls.Config, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sounding test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return cert, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

func countSOA(b []byte) int {
	var m dns.Msg
	if m.Unpack(b) != nil {
		return 0
	}
	n := 0
	for _, r := range m.Answer {
		if r.Type == dns.TypeSOA {
			n++
		}
	}
	return n
}

func countAnswers(b []byte) int {
	var m dns.Msg
	if m.Unpack(b) != nil {
		return 0
	}
	return len(m.Answer)
}
