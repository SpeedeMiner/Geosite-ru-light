package main

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"
)

// Official distribution: https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt
// The embedded mirror is authenticated by the independently documented DER pin.
//go:embed certs/russian_trusted_root_ca.pem
var russianRootPEM []byte

// Official source: https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt
// Mirror DER was independently checked against verify_service_tls.RU_SUB_SHA256.
//go:embed certs/russian_trusted_sub_ca.pem
var russianSubPEM []byte

const russianSubSHA256 = "bbbde2103e790b999ec62bd03cf625a5a2e7c316e10afe6a490eedead8b3fd9b"

func loadRussianIntermediate() (*x509.Certificate,error) {
 block,rest:=pem.Decode(russianSubPEM)
 if block==nil || block.Type!="CERTIFICATE" || len(rest)!=0 {
  return nil,errors.New("invalid embedded Russian intermediate PEM")
 }
 digest:=sha256.Sum256(block.Bytes)
 if hex.EncodeToString(digest[:])!=russianSubSHA256 {
  return nil,errors.New("embedded Russian intermediate fingerprint mismatch")
 }
 cert,err:=x509.ParseCertificate(block.Bytes)
 if err!=nil{return nil,err}
 rootBlock,_:=pem.Decode(russianRootPEM)
 if rootBlock==nil{return nil,errors.New("invalid Russian root")}
 root,err:=x509.ParseCertificate(rootBlock.Bytes)
 if err!=nil{return nil,err}
 if !cert.IsCA || cert.CheckSignatureFrom(root)!=nil || cert.CheckSignatureFrom(cert)==nil {
  return nil,errors.New("embedded Russian intermediate is not signed by pinned root")
 }
 return cert,nil
}

const russianRootSHA256 = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"

func loadRussianRoots() (*x509.CertPool, error) {
	block, rest := pem.Decode(russianRootPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("invalid embedded Russian root PEM")
	}
	hash := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(hash[:]) != russianRootSHA256 {
		return nil, errors.New("embedded Russian root fingerprint mismatch")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || cert.CheckSignatureFrom(cert) != nil {
		return nil, errors.New("embedded Russian root is not a self-signed CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

// No fallback on hostname, time, usage, or other non-authority failures.
// Peer intermediates are never trusted as roots. A nil system pool uses
// crypto/x509's default OS trust store. A nil fallback pool disables fallback.
func verifyTLSChain(certs []*x509.Certificate, host string, system, russian *x509.CertPool, now time.Time, supplemental ...*x509.Certificate) (string, error) {
	if len(certs) == 0 || host == "" {
		return "", errors.New("missing TLS peer certificate or hostname")
	}
	leaf := certs[0]
	if err := leaf.VerifyHostname(host); err != nil {
		return "", err
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		DNSName: host, CurrentTime: now, Intermediates: intermediates,
		Roots: system, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := leaf.Verify(opts); err == nil {
		return "system", nil
	} else {
		var unknown x509.UnknownAuthorityError
		if russian == nil || !errors.As(err, &unknown) {
			return "", err
		}
	}
	opts.Roots = russian
 // Only the fallback verification receives the independently pinned sub CA.
 // It is never a trust anchor or supplied to system verification.
 for _, cert := range supplemental {
  if cert != nil { intermediates.AddCert(cert) }
 }
	if _, err := leaf.Verify(opts); err != nil {
		return "", err
	}
	return "russian_trusted_ca", nil
}
