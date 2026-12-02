package aliyun

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

// Parse all supplied PEM blocks. Verify the supplied chain in leaf-first order;
// private PKI roots are valid and a trust anchor does not have to be uploaded.
func publicChain(material string) ([]*x509.Certificate, error) {
	rest := bytes.TrimSpace([]byte(material))
	var chain []*x509.Certificate
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("expected a PEM certificate chain in leaf-first order")
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return nil, errors.New("invalid certificate PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid or unsupported X.509 certificate algorithm (SM2 is unsupported)")
		}
		if len(chain) > 0 {
			previous := chain[len(chain)-1]
			if !bytes.Equal(previous.RawIssuer, cert.RawSubject) || previous.CheckSignatureFrom(cert) != nil {
				return nil, errors.New("certificate chain issuer or signature mismatch")
			}
		}
		chain = append(chain, cert)
		rest = bytes.TrimSpace(remaining)
	}
	if len(chain) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	return chain, nil
}
func materialRef(params map[string]any, name string) (string, error) {
	ref := scalar(params[name])
	if !envRef.MatchString(ref) {
		return "", errors.New("certificate material requires an environment reference")
	}
	value, ok := os.LookupEnv(strings.TrimPrefix(ref, "env:"))
	if !ok || value == "" {
		return "", errors.New("certificate material reference is unavailable")
	}
	return value, nil
}
func certFingerprint(material string) string {
	chain, err := publicChain(material)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(chain[0].Raw)
	return hex.EncodeToString(h[:])
}
func normalizeFingerprint(v any) string {
	return strings.ToLower(strings.ReplaceAll(scalar(v), ":", ""))
}
func validateImport(c cn.Change) error {
	var pub, key string
	var ca bool
	switch c.Target.Kind + "/" + c.Action {
	case "certificate/import":
		pub, key = "Cert", "Key"
	case "clb-server-certificate/upload":
		if c.Parameters["AliCloudCertificateId"] != nil {
			if c.Parameters["ServerCertificate"] != nil || c.Parameters["PrivateKey"] != nil {
				return errors.New("choose one CLB certificate source")
			}
			return nil
		}
		pub, key = "ServerCertificate", "PrivateKey"
	case "clb-ca-certificate/upload":
		pub, ca = "CACertificate", true
	case "cdn-domain/set-certificate", "dcdn-domain/set-certificate":
		switch c.Parameters["SSLProtocol"] {
		case "off":
			if c.Parameters["SSLPub"] != nil || c.Parameters["SSLPri"] != nil {
				return errors.New("disabling HTTPS takes no PEM material")
			}
			return nil
		case "on":
		default:
			return errors.New("SSLProtocol must be on or off")
		}
		if c.Parameters["CertType"] == "cas" {
			if scalar(c.Parameters["CertId"]) == "" || c.Parameters["SSLPub"] != nil || c.Parameters["SSLPri"] != nil {
				return errors.New("CAS binding requires CertId without uploaded material")
			}
			return nil
		}
		if c.Parameters["CertType"] != "upload" {
			return errors.New("unsupported edge certificate source")
		}
		pub, key = "SSLPub", "SSLPri"
	case "esa-site/install-certificate", "esa-certificate/rotate":
		switch c.Parameters["Type"] {
		case "cas":
			if scalar(c.Parameters["CasId"]) == "" || c.Parameters["Certificate"] != nil || c.Parameters["PrivateKey"] != nil {
				return errors.New("ESA CAS binding requires CasId without uploaded material")
			}
			return nil
		case "upload":
			pub, key = "Certificate", "PrivateKey"
		default:
			return errors.New("unsupported ESA certificate source")
		}
	case "certificate-order/request":
		_, err := packageRequestNames(c.Parameters)
		return err
	case "certificate-csr/upload":
		return validateCSR(c.Parameters)
	default:
		return nil
	}
	return validatePEMImport(c, pub, key, ca)
}

func validatePEMImport(c cn.Change, pub string, key string, ca bool) error {
	crt, e := materialRef(c.Parameters, pub)
	if e != nil {
		return e
	}
	chain, e := publicChain(crt)
	if e != nil {
		return e
	}
	now := time.Now()
	for _, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return errors.New("certificate chain contains a certificate outside its validity window")
		}
	}
	if ca {
		if !chain[0].IsCA {
			return errors.New("expected a CA certificate")
		}
		return nil
	}
	if chain[0].IsCA {
		return errors.New("expected a server leaf certificate")
	}
	priv, e := materialRef(c.Parameters, key)
	if e != nil {
		return e
	}
	if _, e = tls.X509KeyPair([]byte(crt), []byte(priv)); e != nil {
		return errors.New("key and certificate must be a matching supported unencrypted PEM pair (SM2 is unsupported)")
	}
	if strings.HasSuffix(c.Target.Kind, "cdn-domain") {
		if err := chain[0].VerifyHostname(c.Target.ID); err != nil {
			return errors.New("uploaded certificate does not cover the selected acceleration domain")
		}
	}
	return nil
}

func signedCSR(params map[string]any) (*x509.CertificateRequest, error) {
	csr, err := materialRef(params, "Csr")
	if err != nil {
		return nil, err
	}
	material := bytes.TrimSpace([]byte(csr))
	if !bytes.HasPrefix(material, []byte("-----BEGIN CERTIFICATE REQUEST-----")) && !bytes.HasPrefix(material, []byte("-----BEGIN NEW CERTIFICATE REQUEST-----")) {
		return nil, errors.New("invalid CSR PEM")
	}
	block, rest := pem.Decode(material)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("invalid CSR PEM")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil {
		return nil, errors.New("invalid or unsupported CSR signature (SM2 is unsupported)")
	}
	return request, nil
}

// Package orders use the CSR common name when a CSR is supplied. CAS requires
// the Domain field for multiple names and limits each order to five names.
func packageNames(domain string) ([]string, error) {
	parts := strings.Split(domain, ",")
	names := make([]string, 0, len(parts))
	if len(parts) > 5 {
		return nil, errors.New("a package order supports at most five domains")
	}
	wildcard := strings.HasPrefix(strings.TrimSpace(parts[0]), "*.")
	for _, v := range parts {
		v = strings.TrimSpace(v)
		base, star := strings.CutPrefix(v, "*.")
		host, err := cn.EndpointHostname(base)
		if err != nil || wildcard != star {
			return nil, errors.New("invalid or mixed certificate package domain names")
		}
		if star {
			host = "*." + host
		}
		names = append(names, host)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func validatePackageRequest(_ cn.ResourceRef, params map[string]any) error {
	if domain := scalar(params["Domain"]); domain != "" {
		_, err := packageNames(domain)
		return err
	}
	if params["Csr"] == nil {
		return errors.New("certificate package request requires Domain or a signed CSR")
	}
	return nil
}

// Return only normalized public DNS identities. The CSR subject, contacts,
// signature and encoding do not enter observations or errors.
func packageRequestNames(params map[string]any) ([]string, error) {
	domain := scalar(params["Domain"])
	if params["Csr"] == nil {
		return packageNames(domain)
	}
	csr, err := signedCSR(params)
	if err != nil {
		return nil, err
	}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return nil, errors.New("certificate package requires an RSA key of at least 2048 bits")
		}
	case *ecdsa.PublicKey:
	default:
		return nil, errors.New("certificate package requires an RSA or ECDSA CSR")
	}
	if strings.Contains(csr.Subject.CommonName, ",") {
		return nil, errors.New("a certificate request requires one DNS common name")
	}
	common, err := packageNames(csr.Subject.CommonName)
	if err != nil {
		return nil, errors.New("a certificate request requires a DNS common name")
	}
	if domain == "" {
		return common, nil
	}
	requested, err := packageNames(domain)
	if err != nil {
		return nil, err
	}
	if len(requested) == 1 {
		return common, nil
	} // CAS gives the submitted CSR common name precedence.
	if !slices.Contains(requested, common[0]) {
		return nil, errors.New("requested domains must include the CSR common name used by CAS")
	}
	return requested, nil
}

func validateCSR(params map[string]any) error {
	request, e := signedCSR(params)
	if e != nil {
		return e
	}
	if params["Key"] == nil {
		return nil
	}
	val, e := materialRef(params, "Key")
	if e != nil {
		return e
	}
	b, rest := pem.Decode([]byte(val))
	if b == nil || len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("invalid CSR private key PEM")
	}
	var signer any
	switch b.Type {
	case "PRIVATE KEY":
		signer, e = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		signer, e = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		signer, e = x509.ParseECPrivateKey(b.Bytes)
	default:
		return errors.New("unsupported CSR private key type")
	}
	s, ok := signer.(crypto.Signer)
	if e != nil || !ok {
		return errors.New("invalid CSR private key")
	}
	actual, e := x509.MarshalPKIXPublicKey(s.Public())
	if e != nil || !bytes.Equal(actual, request.RawSubjectPublicKeyInfo) {
		return errors.New("CSR and private key do not match")
	}
	return nil
}

// Providers can return a public certificate as PEM or base64 DER. An opaque
// public key without the signed leaf cannot establish certificate identity.
func observedFingerprint(material string) string {
	if f := certFingerprint(material); f != "" {
		return f
	}
	der, e := base64.StdEncoding.DecodeString(strings.TrimSpace(material))
	if e != nil {
		return ""
	}
	if f := certFingerprint(string(der)); f != "" {
		return f
	}
	crt, e := x509.ParseCertificate(der)
	if e != nil {
		return ""
	}
	digest := sha256.Sum256(crt.Raw)
	return hex.EncodeToString(digest[:])
}
