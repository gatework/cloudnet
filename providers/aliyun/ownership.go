package aliyun

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

// DomainOwnership is the result of an account-scoped CDN challenge or native verification.
// TXTLabel and FilePath refer to the registrable domain's DNS zone and web root.
type DomainOwnership struct {
	Target     cn.ResourceRef `json:"target"`
	Method     string         `json:"method"`
	VerifyType string         `json:"verify_type,omitempty"`
	Status     string         `json:"status"`
	Content    string         `json:"content,omitempty"`
	TXTLabel   string         `json:"txt_label,omitempty"`
	FilePath   string         `json:"file_path,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	At         time.Time      `json:"at"`
}

var challengeContent = regexp.MustCompile(`^verify_[A-Za-z0-9_-]{1,256}$`)

// DomainOwnershipChallenge reads the public value before an acceleration domain exists.
func (p *Provider) DomainOwnershipChallenge(ctx context.Context, ref cn.ResourceRef) (DomainOwnership, error) {
	return p.domainOwnership(ctx, ref, "", false)
}

// VerifyDomainOwnership asks the product to perform DNS or file verification independently
// of the inventory. This read-only RAM operation does not add a domain or publish records.
func (p *Provider) VerifyDomainOwnership(ctx context.Context, ref cn.ResourceRef, verifyType string) (DomainOwnership, error) {
	return p.domainOwnership(ctx, ref, verifyType, true)
}
func (p *Provider) domainOwnership(ctx context.Context, ref cn.ResourceRef, verifyType string, verify bool) (DomainOwnership, error) {
	out := DomainOwnership{Target: ref, VerifyType: verifyType, Status: "unconfirmed", At: time.Now().UTC()}
	product := strings.TrimSuffix(ref.Kind, "-domain")
	domain := strings.TrimPrefix(ref.ID, "*.")
	if ref.Provider != "aliyun" || ref.Region != "" || ref.Account == "" || !validNamespace(ref) || (ref.Kind != "cdn-domain" && ref.Kind != "dcdn-domain") || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil || !edgeAddress(domain) {
		return out, errors.New("one global CDN/DCDN acceleration domain and account are required")
	}
	args := map[string]any{"DomainName": ref.ID}
	out.Method = "DescribeVerifyContent"
	if product == "dcdn" {
		out.Method = "DescribeDcdnVerifyContent"
	}
	if verify {
		if verifyType != "dnsCheck" && verifyType != "fileCheck" {
			return out, errors.New("verification method must be dnsCheck or fileCheck")
		}
		out.Method = "VerifyDomainOwner"
		if product == "dcdn" {
			out.Method = "VerifyDcdnDomainOwner"
		}
		args["VerifyType"] = verifyType
	}
	body, e := p.caller.Call(ctx, product, ref.Account, "", out.Method, args)
	if e != nil {
		return out, e
	}
	out.RequestID = scalar(body["RequestId"])
	if out.RequestID == "" {
		return out, errors.New("missing native ownership request identity")
	}
	content := scalar(body["Content"])
	if content != "" && !challengeContent.MatchString(content) {
		return out, errors.New("unrecognized native ownership challenge")
	}
	if !verify || product == "cdn" && content != "" {
		if content == "" {
			return out, errors.New("cloud did not return an ownership challenge")
		}
		out.Content, out.TXTLabel, out.FilePath = content, "verification", "/verification.html"
		if !verify {
			out.Status = "challenge"
			return out, nil
		}
		return out, errors.New("CDN returned a challenge instead of confirming ownership")
	}
	out.Status = "verified"
	return out, nil
}

// Ownership expectations can precede a create step because the cloud verification
// operates on the claimed DNS name independently of existing resources.
func ownershipExpectation(x cn.Expectation) bool {
	if x.Absent || x.Target.Region != "" || (x.Target.Kind != "cdn-ownership" && x.Target.Kind != "dcdn-ownership") || x.Field != "verified_by" {
		return false
	}
	s := scalar(x.Equals)
	return s == "dnsCheck" || s == "fileCheck"
}
func (p *Provider) checkDomainOwnership(ctx context.Context, x cn.Expectation) (bool, error) {
	if !ownershipExpectation(x) {
		return false, errors.New("unsupported edge ownership expectation")
	}
	r := x.Target
	r.Kind = strings.TrimSuffix(r.Kind, "-ownership") + "-domain"
	out, e := p.VerifyDomainOwnership(ctx, r, scalar(x.Equals))
	return e == nil && out.Status == "verified", e
}
