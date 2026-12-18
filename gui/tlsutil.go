package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
)

// selfSigned returns the certificate this program makes for itself: made on first start, kept in DATA/tls
// (key 0600), and made again when it has under 30 days left or the names it must cover have changed.
func selfSigned(dataDir string, names []string) (tls.Certificate, string, error) {
	dir := filepath.Join(dataDir, "tls")
	crt, key := filepath.Join(dir, "self.pem"), filepath.Join(dir, "self.key")
	want := strings.Join(names, ",")
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil && len(c.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil &&
			time.Until(leaf.NotAfter) > 30*24*time.Hour && leaf.Subject.OrganizationalUnit != nil &&
			strings.Join(leaf.Subject.OrganizationalUnit, ",") == want {
			return c, fingerprint(c.Certificate[0]), nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "f5-cert-push-gui", Organization: []string{"f5-cert-push"}, OrganizationalUnit: []string{want}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kb, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.LoadX509KeyPair(crt, key)
	return c, fingerprint(der), err
}

func fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	var b strings.Builder
	for i, x := range h {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02X", x)
	}
	return b.String()
}

// tlsConfig builds the server's TLS settings for the chosen mode; nil means plain HTTP.
func tlsConfig(st settings.Settings, dataDir string, names []string) (*tls.Config, string, error) {
	var cert tls.Certificate
	var fp string
	var err error
	switch st.TLS {
	case settings.TLSSelfSigned:
		cert, fp, err = selfSigned(dataDir, names)
	case settings.TLSCustom:
		cert, err = tls.LoadX509KeyPair(st.CertFile, st.KeyFile)
		if err == nil && len(cert.Certificate) > 0 {
			fp = fingerprint(cert.Certificate[0])
		}
	default:
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, fp, nil
}
