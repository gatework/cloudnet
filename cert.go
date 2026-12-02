package cloudnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ExpiryFinding records the expiry of one certificate, binding, or subscription as of the evaluation time.
type ExpiryFinding struct {
	Subject  string      `json:"subject"`
	Ref      ResourceRef `json:"ref"`
	Name     string      `json:"name,omitempty"`
	State    string      `json:"state"`
	NotAfter *time.Time  `json:"not_after,omitempty"`
	Coverage string      `json:"coverage"`
}

// HasCertificateExpiry identifies inventory kinds with certificate or subscription clocks.
func HasCertificateExpiry(kind string) bool {
	switch kind {
	case "certificate", "esa-certificate", "clb-ca-certificate", "clb-server-certificate", "cdn-certificate-binding", "dcdn-certificate-binding", "certificate-instance":
		return true
	}
	return false
}

// CertificateExpiry includes expired, soon-to-expire, and undated certificate evidence.
func CertificateExpiry(s Snapshot, now time.Time, within time.Duration) []ExpiryFinding {
	g := indexSnapshot(s)
	findings := []ExpiryFinding{}
	for _, r := range s.Resources {
		clocks := map[string]string{}
		switch r.Ref.Kind {
		case "certificate", "esa-certificate":
			clocks["certificate"] = "NotAfter"
		case "clb-ca-certificate", "clb-server-certificate":
			clocks["certificate"] = "ExpireTime"
		case "cdn-certificate-binding", "dcdn-certificate-binding":
			clocks["certificate"] = "CertExpireTime"
		case "certificate-instance":
			clocks["subscription"] = "InstanceEndTime"
			if fieldString(r.Fields["CertificateId"]) != "" || r.Fields["CertificateNotAfter"] != nil {
				clocks["certificate"] = "CertificateNotAfter"
			}
		}
		for subject, key := range clocks {
			f := ExpiryFinding{Subject: subject, Ref: r.Ref, Name: r.Name, Coverage: g.status(r.Ref)}
			t, ok := certTime(fieldString(r.Fields[key]))
			if !ok && strings.HasPrefix(r.Ref.Kind, "clb-") {
				t, ok = certTime(fieldString(r.Fields["ExpireTimeStamp"]))
			}
			switch {
			case !ok:
				f.State = "unknown"
			case !t.After(now):
				f.State = "expired"
			case !t.After(now.Add(within)):
				f.State = "expiring"
			default:
				continue
			}
			if ok {
				f.NotAfter = &t
			}
			findings = append(findings, f)
		}
	}
	slices.SortFunc(findings, func(a, b ExpiryFinding) int {
		if a.NotAfter == nil && b.NotAfter != nil {
			return 1
		}
		if b.NotAfter == nil && a.NotAfter != nil {
			return -1
		}
		if a.NotAfter != nil && b.NotAfter != nil && !a.NotAfter.Equal(*b.NotAfter) {
			return a.NotAfter.Compare(*b.NotAfter)
		}
		if a.Ref == b.Ref {
			return strings.Compare(a.Subject, b.Subject)
		}
		return strings.Compare(a.Ref.Key(), b.Ref.Key())
	})
	return findings
}
func certTime(s string) (time.Time, bool) {
	for _, format := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05 -0700 MST", "2006-01-02 15:04:05 GMT", "2006-01-02 15:04:05"} {
		if t, e := time.Parse(format, s); e == nil {
			return t.UTC(), true
		}
	}
	if n, e := strconv.ParseInt(s, 10, 64); e == nil && n > 0 {
		switch len(s) {
		case 10:
			return time.Unix(n, 0).UTC(), true
		case 13:
			return time.UnixMilli(n).UTC(), true
		}
	}
	return time.Time{}, false
}

// TLSProbe identifies the address, port, and SNI used for an endpoint handshake.
type TLSProbe struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	Port       int    `json:"port,omitempty"`
}

// TLSFailure is a public diagnostic. It never contains a remote error string.
type TLSFailure string

// Failure categories stored for unsuccessful TLS probes.
const (
	TLSConnection  TLSFailure = "connection"
	TLSTimeout     TLSFailure = "timeout"
	TLSLookup      TLSFailure = "dns_lookup"
	TLSHostname    TLSFailure = "hostname"
	TLSTrust       TLSFailure = "trust_chain"
	TLSValidity    TLSFailure = "validity_period"
	TLSCertificate TLSFailure = "certificate_invalid"
	TLSHandshake   TLSFailure = "handshake"
	TLSCancelled   TLSFailure = "cancelled"
)

func (f TLSFailure) valid() bool {
	switch f {
	case TLSConnection, TLSTimeout, TLSLookup, TLSHostname, TLSTrust, TLSValidity, TLSCertificate, TLSHandshake, TLSCancelled:
		return true
	}
	return false
}

func tlsFailure(err error, fallback TLSFailure) TLSFailure {
	if errors.Is(err, context.Canceled) {
		return TLSCancelled
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return TLSTimeout
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return TLSLookup
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return TLSHostname
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return TLSTrust
	}
	if _, ok := errors.AsType[x509.SystemRootsError](err); ok {
		return TLSTrust
	}
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		if e.Reason == x509.Expired {
			return TLSValidity
		}
		return TLSCertificate
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return TLSCertificate
	}
	return fallback
}

// TLSResult contains the public evidence and failure category of one TLS probe.
type TLSResult struct {
	TrustBundleSHA256 string     `json:"trust_bundle_sha256,omitempty"`
	Failure           TLSFailure `json:"failure,omitempty"`
	ServerName        string     `json:"server_name"`
	Peer              string     `json:"peer,omitempty"`
	ObservedAt        time.Time  `json:"observed_at"`
	Verified          bool       `json:"verified"`
	Fingerprint       string     `json:"sha256,omitempty"`
	DNSNames          []string   `json:"dns_names,omitempty"`
	NotAfter          time.Time  `json:"not_after,omitzero"`
}

// VerifyTLS probes exactly one TCP/TLS endpoint and verifies the SNI name and issuer.
func VerifyTLS(ctx context.Context, target TLSProbe) (TLSResult, error) {
	return probeTLS(ctx, target, nil)
}

// VerifyTLSWithCA verifies against the supplied public trust bundle only. The
// observation identifies the exact trust file without storing its contents.
func VerifyTLSWithCA(ctx context.Context, target TLSProbe, bundle []byte) (TLSResult, error) {
	if len(bundle) == 0 || len(bundle) > 1024*1024 {
		return TLSResult{}, errors.New("public CA bundle must be 1 byte to 1 MiB")
	}
	roots := x509.NewCertPool()
	data := bytes.TrimSpace(bundle)
	if len(data) == 0 {
		return TLSResult{}, errors.New("CA bundle is empty")
	}
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return TLSResult{}, errors.New("CA bundle must contain only PEM certificates")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return TLSResult{}, errors.New("invalid PEM certificate in CA bundle")
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !crt.IsCA {
			return TLSResult{}, errors.New("invalid CA certificate in bundle")
		}
		roots.AddCert(crt)
		data = bytes.TrimSpace(rest)
	}
	result, err := probeTLS(ctx, target, roots)
	digest := sha256.Sum256(bundle)
	result.TrustBundleSHA256 = hex.EncodeToString(digest[:])
	return result, err
}

// Validate checks the hostname, destination and TCP port before a measurement.
func (t TLSProbe) Validate() error {
	_, _, _, err := t.endpoint()
	return err
}

func (t TLSProbe) endpoint() (string, string, int, error) {
	address := strings.TrimSpace(t.Address)
	if _, err := netip.ParseAddr(address); err != nil {
		if _, err := EndpointHostname(address); err != nil {
			return "", "", 0, errors.New("invalid TLS destination host")
		}
	}
	sni, err := EndpointHostname(t.ServerName)
	if err != nil {
		return "", "", 0, errors.New("invalid TLS SNI hostname")
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return "", "", 0, errors.New("invalid TLS port")
	}
	return address, sni, port, nil
}

func probeTLS(ctx context.Context, t TLSProbe, roots *x509.CertPool) (r TLSResult, err error) {
	defer func() { r.ObservedAt = time.Now().UTC() }()
	address, sni, port, err := t.endpoint()
	if err != nil {
		return r, err
	}
	r.ServerName = sni
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, e := d.DialContext(deadline, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if e != nil {
		r.Failure = tlsFailure(e, TLSConnection)
		return r, e
	}
	defer conn.Close()
	r.Peer = conn.RemoteAddr().String()
	client := tls.Client(conn, &tls.Config{ServerName: sni, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if e := client.HandshakeContext(deadline); e != nil {
		r.Failure = tlsFailure(e, TLSHandshake)
		return r, e
	}
	state := client.ConnectionState()
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		r.Failure = TLSTrust
		return r, fmt.Errorf("server certificate chain was not verified")
	}
	leaf := state.PeerCertificates[0]
	h := sha256.Sum256(leaf.Raw)
	r.Fingerprint = hex.EncodeToString(h[:])
	r.DNSNames = leaf.DNSNames
	r.NotAfter = leaf.NotAfter
	r.Verified = true
	return r, nil
}
