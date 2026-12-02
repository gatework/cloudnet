package aliyun

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

// CAS returns no recipient-side ID. Read using the recipient's own profile and
// identify the same public leaf by its SHA-256, independent of its assigned ID.
func shareAvailability(ctx context.Context, p *Provider, c cn.Change, source *cn.Resource) (bool, string, error) {
	if source == nil {
		return false, "", errors.New("source certificate is unavailable")
	}
	target := scalar(c.Parameters["TargetUserId"])
	n, err := strconv.ParseInt(target, 10, 64)
	if err != nil || n < 1 || source.Ref.Account == target {
		return false, "", errors.New("sharing requires a distinct recipient account ID")
	}
	if !slices.Contains([]string{"BUY", "TEST"}, strings.ToUpper(scalar(source.Fields["CertificateSource"]))) || !slices.Contains([]string{"issued", "willexpire"}, strings.ToLower(source.State)) {
		return false, "", errors.New("share requires an issued Alibaba Cloud purchased or personal test certificate")
	}
	if p.ShareAccount == nil {
		return false, "", errors.New("recipient account reader is required to verify certificate sharing")
	}
	recipient, err := p.ShareAccount(target)
	if err != nil {
		return false, "", err
	}
	if recipient == nil {
		return false, "", errors.New("no recipient account reader")
	}
	digestFor := func(reader *Provider, ref cn.ResourceRef) (string, error) {
		id, e := strconv.ParseInt(ref.ID, 10, 64)
		if e != nil {
			return "", e
		}
		b, e := reader.caller.Call(ctx, "cas", ref.Account, ref.Region, "GetUserCertificateDetail", map[string]any{"CertId": id, "CertFilter": true})
		if e != nil {
			return "", e
		}
		fp := normalizeFingerprint(b["CertSha2"])
		if !sha256Text(fp) {
			return "", errors.New("CAS did not return a public SHA-256 certificate fingerprint")
		}
		return fp, nil
	}
	expected, err := digestFor(p, source.Ref)
	if err != nil {
		return false, "", err
	}
	spec := recipient.byKind["certificate"]
	name := scalar(source.Fields["CommonName"])
	serial := scalar(source.Fields["Serial"])
	if name != "" {
		spec.Defaults = map[string]any{"Keyword": name}
	}
	found := false
	err = recipient.read(ctx, spec, target, source.Ref.Region, nil, func(row cn.Resource, _ []cn.Relation) error {
		if serial != "" && !strings.EqualFold(serial, scalar(row.Fields["Serial"])) {
			return nil
		}
		if name != "" && !strings.EqualFold(name, scalar(row.Fields["CommonName"])) {
			return nil
		}
		fp, e := digestFor(recipient, row.Ref)
		if e != nil {
			return e
		}
		found = found || fp == expected
		return nil
	})
	return found, expected, err
}
func sha256Text(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
