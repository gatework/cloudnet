package aliyun

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

func TestCertificateRenewalRequiresPrepaidOrderAndBindsReturnedOrder(t *testing.T) {
	old := cn.Resource{Ref: cn.ResourceRef{Provider: "aliyun", Account: "owner", Region: "cn-hangzhou", Kind: "certificate-order", ID: "41"}, State: "WILLEXPIRED", Fields: map[string]any{"SourceType": "cpack", "ProductCode": "dv-plan", "CertificateId": 10}}
	change := cn.Change{Target: old.Ref, Action: "renew-package-order"}
	used := int64(4)
	var writes int
	var requested int64
	p := New(fakeCalls(func(_ context.Context, product, account, region, method string, args map[string]any) (map[string]any, error) {
		if product != "cas" || account != "owner" || region != "cn-hangzhou" {
			t.Fatalf("wrong scope %s %s %s", product, account, region)
		}
		switch method {
		case "DescribeCertificateState":
			if scalar(args["OrderId"]) != "41" {
				t.Fatal(args)
			}
			return map[string]any{"Type": "certificate", "CertId": 10, "PrivateKey": "forbidden-material"}, nil
		case "DescribePackageState":
			if args["ProductCode"] != "dv-plan" {
				t.Fatal(args)
			}
			return map[string]any{"TotalCount": 5, "UsedCount": used, "ProductCode": "dv-plan"}, nil
		case "RenewCertificateOrderForPackageRequest":
			writes++
			requested, _ = args["OrderId"].(int64)
			return map[string]any{"RequestId": "req-new", "OrderId": 42}, nil
		case "ListUserCertificateOrder":
			return map[string]any{"TotalCount": 1, "CertificateOrderList": []any{map[string]any{"OrderId": 42, "Status": "PAYED", "ProductCode": "dv-plan", "SourceType": "cpack"}}}, nil
		default:
			return nil, fmt.Errorf("unexpected %s", method)
		}
	}))
	_, evidence, e := casRenewGuard(t.Context(), p, change, &old)
	if e != nil || strings.Contains(fmt.Sprint(evidence), "forbidden-material") {
		t.Fatal(e, evidence)
	}
	used = 5
	if _, _, e := casRenewGuard(t.Context(), p, change, &old); e == nil {
		t.Fatal("zero remaining package quota accepted")
	}
	used = 4
	old.Fields["SourceType"] = "buy"
	if _, _, e := casRenewGuard(t.Context(), p, change, &old); e == nil {
		t.Fatal("purchase order accepted")
	}
	old.Fields["SourceType"] = "cpack"
	res, e := p.Execute(t.Context(), change, "token")
	if e != nil || res.ResourceID != "42" || requested != 41 || writes != 1 {
		t.Fatal(res, e, requested, writes)
	}
	_, ok, e := casRenewObserved(t.Context(), p, change, res, &old)
	if !ok || e != nil {
		t.Fatal(ok, e)
	}
	res.ResourceID = "41"
	_, ok, e = casRenewObserved(t.Context(), p, change, res, &old)
	if ok || e != nil {
		t.Fatal("the previous order confirmed renewal", ok, e)
	}
}
func TestCertificateInstanceApplicationExcludesOldIssuanceAndSecrets(t *testing.T) {
	at := time.Now().UTC()
	start := at.Add(-time.Hour)
	stage := func(id int, when time.Time) string {
		return fmt.Sprintf(`{"orderProgress":[{"certificateId":%d,"stages":[{"name":"apply","status":"completed","time":%d},{"name":"issue","status":"completed","time":%d}]}],"secret":"forbidden-material"}`, id, when.UnixMilli(), when.Add(time.Second).UnixMilli())
	}
	b := map[string]any{"InstanceId": "cas-sub", "Status": "willExpire", "InstanceType": "BUY", "OrderEndTime": at.Add(180 * 24 * time.Hour).UnixMilli(), "Domain": "service.example.test", "CertificateId": 10, "CertificateStatus": "willExpire", "ContactIdList": []any{21, 22}, "Csr": "forbidden-material", "DingGroupList": []any{"forbidden-material"}, "DomainValidationList": []any{map[string]any{"Domain": "service.example.test", "ValidationType": "TXT", "ValidationKey": "_acme", "ValidationValue": "forbidden-material"}}, "OrderProgress": stage(10, start), "CertificateNotBefore": start.UnixMilli(), "ValidationMethod": "DNS"}
	change := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Account: "owner", Region: "cn-hangzhou", Kind: "certificate-instance", ID: "cas-sub"}, Action: "apply-certificate"}
	receipt := cn.CloudResult{RequestID: "req", SubmittedAt: at}
	writes := 0
	p := New(fakeCalls(func(_ context.Context, _, _, _, method string, args map[string]any) (map[string]any, error) {
		switch method {
		case "GetInstanceDetail":
			if args["InstanceId"] != "cas-sub" {
				t.Fatal(args)
			}
			return b, nil
		case "ApplyCertificate", "UpdateInstance":
			if args["InstanceId"] != "cas-sub" {
				t.Fatal(args)
			}
			writes++
			return map[string]any{"RequestId": "req"}, nil
		case "ListCertificates":
			return map[string]any{"TotalCount": 1, "CertificateList": []any{map[string]any{"CertificateId": 11, "InstanceId": "cas-sub", "Domain": "service.example.test"}}}, nil
		default:
			return nil, fmt.Errorf("unexpected %s", method)
		}
	}))
	_, evidence, e := casRenewGuard(t.Context(), p, change, nil)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := json.Marshal(evidence)
	if e != nil || strings.Contains(string(pub), "forbidden-material") {
		t.Fatal("sensitive review evidence")
	}
	detail, _, e := p.project(p.byKind["certificate-instance-detail"], "owner", "cn-hangzhou", nil, b)
	if e != nil {
		t.Fatal(e)
	}
	pub, e = json.Marshal(detail)
	if e != nil || strings.Contains(string(pub), "forbidden-material") || !strings.Contains(string(pub), "_acme") {
		t.Fatal("bad certificate detail projection")
	}
	prep := change
	prep.Action = "prepare-application"
	prep.Parameters = map[string]any{"Domain": "service.example.test", "ValidationMethod": "DNS", "ContactIdList": []any{22, 21}}
	if e = p.ValidateChange(prep); e != nil {
		t.Fatal(e)
	}
	res, e := p.Execute(t.Context(), prep, "token")
	if e != nil || res.RequestID != "req" {
		t.Fatal(res, e)
	}
	_, ok, e := casRenewObserved(t.Context(), p, prep, res, nil)
	if !ok || e != nil {
		t.Fatal(ok, e)
	}
	res, e = p.Execute(t.Context(), change, "token")
	if e != nil || res.RequestID != "req" || res.ResourceID != "" || writes != 2 {
		t.Fatal(res, e, writes)
	}
	b["Status"] = "pending"
	if _, _, e := casRenewGuard(t.Context(), p, change, nil); e == nil {
		t.Fatal("pending application accepted for another submission")
	}
	b["CertificateStatus"] = "issued"
	b["Status"] = "normal"
	_, ok, e = casRenewObserved(t.Context(), p, change, receipt, nil)
	if ok || e != nil {
		t.Fatal("stale old certificate accepted", ok, e)
	}
	b["CertificateId"] = 11
	b["OrderProgress"] = stage(11, at.Add(time.Second))
	_, ok, e = casRenewObserved(t.Context(), p, change, receipt, nil)
	if !ok || e != nil {
		t.Fatal(ok, e)
	}
	b["InstanceType"] = "TEST"
	if _, _, e := casRenewGuard(t.Context(), p, change, nil); e == nil {
		t.Fatal("accepted non-subscription instance")
	}
	// No purchase, automatic subscription extension, or payment fields can be sent.
	for _, key := range []string{"AutoPay", "AutoRenew", "AutoReissue", "Period"} {
		prep.Parameters[key] = "1"
		if e := p.ValidateChange(prep); e == nil {
			t.Fatal("accepted " + key)
		}
		delete(prep.Parameters, key)
	}
	b["InstanceType"] = "BUY"
	b["Status"] = "inactive"
	b["OrderEndTime"] = strconv.FormatInt(at.Add(-time.Hour).Unix(), 10)
	if _, _, e := casRenewGuard(t.Context(), p, change, nil); e == nil {
		t.Fatal("expired entitlement accepted")
	}
}
