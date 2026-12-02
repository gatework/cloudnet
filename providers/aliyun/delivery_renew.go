package aliyun

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

type casOrderStage struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Time   int64  `json:"time"`
}
type casOrderProgress struct {
	CertificateID int64           `json:"certificateId"`
	Stages        []casOrderStage `json:"stages"`
}

func certificateProgress(raw any) []casOrderProgress {
	var wrapper struct {
		Orders []casOrderProgress `json:"orderProgress"`
	}
	if err := json.Unmarshal([]byte(scalar(raw)), &wrapper); err != nil {
		return nil
	}
	var issued []casOrderProgress
	for _, row := range wrapper.Orders {
		if row.CertificateID <= 0 {
			continue
		}
		var stages []casOrderStage
		for _, s := range row.Stages {
			switch s.Name {
			case "apply", "domainValidation", "issue":
			default:
				continue
			}
			switch s.Status {
			case "pending", "processing", "completed", "failed":
			default:
				continue
			}
			stages = append(stages, s)
		}
		row.Stages = stages
		issued = append(issued, row)
	}
	return issued
}
func projectCertificateApplication(r *cn.Resource, _ *cn.Resource, raw map[string]any) []cn.Relation {
	// Contact details, the CSR, validation responses and raw order progress may
	// contain sensitive content. Only retain challenge names and typed stages.
	var challenges []map[string]any
	for _, v := range objectsOf(raw["DomainValidationList"]) {
		pub := map[string]any{}
		for _, k := range []string{"Domain", "RootDomain", "ValidationType", "ValidationKey", "CnameKey"} {
			if val := scalar(v[k]); val != "" {
				pub[k] = val
			}
		}
		if len(pub) > 0 {
			challenges = append(challenges, pub)
		}
	}
	if len(challenges) > 0 {
		r.Fields["DCV"] = challenges
	}
	if progress := certificateProgress(raw["OrderProgress"]); len(progress) > 0 {
		r.Fields["IssuanceProgress"] = progress
	}
	return nil
}

func validateCertificatePreparation(_ cn.ResourceRef, m map[string]any) error {
	method := scalar(m["GenerateCsrMethod"])
	if method != "" && method != "online" && method != "upload" {
		return errors.New("GenerateCsrMethod must be online or upload")
	}
	_, hasCSR := m["Csr"]
	if hasCSR != (method == "upload") {
		return errors.New("a CSR reference requires GenerateCsrMethod=upload")
	}
	if !hasCSR && strings.TrimSpace(scalar(m["Domain"])) == "" {
		return errors.New("set the certificate domain or an uploaded CSR")
	}
	return nil
}

func casApplicationRequest(c cn.Change) bool {
	return c.Target.Kind == "certificate-instance" && (c.Action == "prepare-application" || c.Action == "apply-certificate")
}

func casTime(v any) time.Time {
	n, err := strconv.ParseInt(scalar(v), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	if n >= 100000000000 {
		return time.UnixMilli(n).UTC()
	}
	return time.Unix(n, 0).UTC()
}

func publicCSRHash(csr string) (string, error) {
	b, rest := pem.Decode([]byte(csr))
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return "", errors.New("invalid public CSR")
	}
	x, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || x.CheckSignature() != nil {
		return "", errors.New("CSR signature is invalid")
	}
	h := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(h[:]), nil
}
func casDetail(ctx context.Context, p *Provider, ref cn.ResourceRef) (map[string]any, error) {
	body, e := p.caller.Call(ctx, "cas", ref.Account, ref.Region, "GetInstanceDetail", map[string]any{"InstanceId": ref.ID})
	if e != nil {
		return nil, e
	}
	if scalar(body["InstanceId"]) != ref.ID {
		return nil, errors.New("CAS returned a different or absent instance identifier")
	}
	return body, nil
}
func casRenewGuard(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, any, error) {
	if c.Target.Kind == "certificate-order" && c.Action == "renew-package-order" {
		return guardPackageRenewal(ctx, p, c, r)
	}
	if !casApplicationRequest(c) {
		return false, nil, nil
	}
	b, e := casDetail(ctx, p, c.Target)
	if e != nil {
		return true, nil, e
	}
	if !strings.EqualFold(scalar(b["InstanceType"]), "BUY") {
		return true, nil, errors.New("an existing paid public certificate subscription is required")
	}
	end := casTime(b["OrderEndTime"])
	if end.IsZero() {
		end = casTime(b["InstanceEndTime"])
	}
	if !end.After(time.Now()) {
		return true, nil, errors.New("no current subscription entitlement; handle renewal in the billing workflow")
	}
	switch scalar(b["Status"]) {
	case "inactive", "willExpire":
	case "normal":
		if s := scalar(b["CertificateStatus"]); s != "willExpire" && s != "expired" {
			return true, nil, errors.New("instance is active without an expiring certificate")
		}
	default:
		return true, nil, errors.New("instance is not available for a new application")
	}
	if c.Action == "apply-certificate" {
		if scalar(b["Domain"]) == "" && scalar(b["Csr"]) == "" {
			return true, nil, errors.New("complete the instance application information before submission")
		}
	} else if _, ok := c.Parameters["Csr"]; ok {
		raw, e := materialRef(c.Parameters, "Csr")
		if e != nil {
			return true, nil, e
		}
		if _, e = publicCSRHash(raw); e != nil {
			return true, nil, e
		}
	}
	return casRenewalBaseline(c, b, end)
}

func casRenewalBaseline(c cn.Change, b map[string]any, end time.Time) (bool, any, error) {
	// The review baseline captures the application identity and public settings.
	evidence := map[string]any{"instance_id": c.Target.ID, "entitlement_end": end}
	for _, k := range []string{"Status", "CertificateId", "Domain", "CertificateName", "ValidationMethod", "KeyAlgorithm", "GenerateCsrMethod", "CertificateStatus", "OrderProgress"} {
		if k == "OrderProgress" {
			if progress := certificateProgress(b[k]); len(progress) > 0 {
				evidence["issued_progress"] = progress
			}
			continue
		}
		if b[k] != nil {
			evidence[k] = b[k]
		}
	}
	for _, k := range []string{"CompanyId", "ContactIdList", "Csr"} {
		if v, ok := b[k]; ok {
			// Include an opaque digest to detect a concurrent edit without putting
			// contact IDs, CSR content, or contact details in the review.
			raw, e := json.Marshal(v)
			if e != nil {
				return true, nil, e
			}
			digest := sha256.Sum256(raw)
			evidence[k+"_digest"] = hex.EncodeToString(digest[:])
		}
	}
	return true, evidence, nil
}

func guardPackageRenewal(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (bool, any, error) {
	if r == nil || r.State != "WILLEXPIRED" || !strings.EqualFold(scalar(r.Fields["SourceType"]), "cpack") {
		return true, nil, errors.New("V1 renewal requires an expiring order from a prepaid certificate package")
	}
	code := scalar(r.Fields["ProductCode"])
	if code == "" {
		return true, nil, errors.New("order has no package specification")
	}
	id, e := strconv.ParseInt(c.Target.ID, 10, 64)
	if e != nil {
		return true, nil, e
	}
	status, e := p.caller.Call(ctx, "cas", r.Ref.Account, r.Ref.Region, "DescribeCertificateState", map[string]any{"OrderId": id})
	if e != nil {
		return true, nil, e
	}
	if scalar(status["Type"]) != "certificate" {
		return true, nil, errors.New("old order has no issued certificate")
	}
	q, e := p.caller.Call(ctx, "cas", r.Ref.Account, r.Ref.Region, "DescribePackageState", map[string]any{"ProductCode": code})
	if e != nil {
		return true, nil, e
	}
	total, e1 := strconv.ParseInt(scalar(q["TotalCount"]), 10, 64)
	used, e2 := strconv.ParseInt(scalar(q["UsedCount"]), 10, 64)
	if scalar(q["ProductCode"]) != code || e1 != nil || e2 != nil || used < 0 || used >= total {
		return true, nil, errors.New("insufficient or unconfirmed prepaid quota for the order specification")
	}
	return true, map[string]any{"product_code": code, "prepaid_remaining": total - used, "previous_certificate_id": status["CertId"]}, nil
}

func casRenewObserved(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	if c.Target.Kind == "certificate-order" && c.Action == "renew-package-order" {
		return observePackageRenewal(ctx, p, c, r, result)
	}
	if !casApplicationRequest(c) {
		return false, false, nil
	}
	if result.RequestID == "" {
		return true, false, nil
	}
	b, e := casDetail(ctx, p, c.Target)
	if e != nil {
		return true, false, e
	}
	if c.Action == "prepare-application" {
		return observeApplicationPreparation(c, b)
	}
	// A submitted request may need operator-assisted DCV. Keep the application
	// unverified until a new issuance can be tied to this instance and request.
	if result.SubmittedAt.IsZero() || !strings.EqualFold(scalar(b["CertificateStatus"]), "issued") {
		return true, false, nil
	}
	id := scalar(b["CertificateId"])
	if !positiveCertificateID(id) {
		return true, false, nil
	}
	fresh := false
	for _, proposal := range certificateProgress(b["OrderProgress"]) {
		if strconv.FormatInt(proposal.CertificateID, 10) != id {
			continue
		}
		applied, issued := false, false
		for _, stage := range proposal.Stages {
			ts := casTime(fmt.Sprint(stage.Time))
			if ts.Before(result.SubmittedAt) || stage.Status != "completed" {
				continue
			}
			switch stage.Name {
			case "apply":
				applied = true
			case "issue":
				issued = true
			}
		}
		fresh = fresh || applied && issued
	}
	// Some product variants supply validity instead of the progress history.
	if !fresh && !casTime(b["CertificateNotBefore"]).After(result.SubmittedAt) {
		return true, false, nil
	}
	ref := c.Target
	ref.Kind, ref.ID = "certificate", id
	newCert, found, e := p.lookup(ctx, ref)
	if e != nil || !found {
		return true, false, e
	}
	return true, scalar(newCert.Fields["InstanceId"]) == c.Target.ID, nil
}

func observePackageRenewal(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	if result.RequestID == "" || result.ResourceID == "" || result.ResourceID == c.Target.ID {
		return true, false, nil
	}
	fresh := c.Target
	fresh.ID = result.ResourceID
	row, found, e := p.lookup(ctx, fresh)
	if e != nil || !found {
		return true, false, e
	}
	if !strings.EqualFold(scalar(row.Fields["SourceType"]), "cpack") {
		return true, false, nil
	}
	if r != nil && scalar(r.Fields["ProductCode"]) != "" && scalar(row.Fields["ProductCode"]) != scalar(r.Fields["ProductCode"]) {
		return true, false, nil
	}
	switch row.State {
	case "PAID", "CHECKING", "ISSUED", "WILLEXPIRED":
		return true, true, nil
	}
	return true, false, nil
}

func observeApplicationPreparation(c cn.Change, b map[string]any) (bool, bool, error) {
	for k, v := range c.Parameters {
		switch k {
		case "Csr":
			raw, e := materialRef(c.Parameters, "Csr")
			if e != nil {
				return true, false, e
			}
			want, e := publicCSRHash(raw)
			if e != nil {
				return true, false, e
			}
			// An absent or incomplete cloud CSR has no fingerprint.
			got, _ := publicCSRHash(scalar(b["Csr"]))
			if got != want {
				return true, false, nil
			}
		case "ContactIdList":
			if !sameNetworkSet(v, b[k]) {
				return true, false, nil
			}
		default:
			if !equivalent(v, b[k]) {
				return true, false, nil
			}
		}
	}
	return true, len(c.Parameters) > 0, nil
}

func positiveCertificateID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0
}
