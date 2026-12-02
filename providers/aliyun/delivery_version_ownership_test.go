package aliyun

import (
	"errors"
	"testing"

	cn "github.com/gatework/cloudnet"
)

func TestOwnershipQueriesWithoutInventoryAndProductSpecificResponses(t *testing.T) {
	for _, product := range []string{"cdn", "dcdn"} {
		t.Run(product, func(t *testing.T) {
			ref := cn.ResourceRef{Provider: "aliyun", Kind: product + "-domain", Account: "123", ID: "new.example.com"}
			challenge := "verify_abc123"
			returned := ""
			rejected := false
			p := newProvider(deliveryCaller(func(prod, account, region, method string, params map[string]any) (map[string]any, error) {
				if prod != product || account != ref.Account || region != "" || params["DomainName"] != ref.ID {
					t.Fatal(method, params)
				}
				if err := (&SDK{}).Validate(prod, method, params); err != nil {
					t.Fatal(err)
				}
				switch method {
				case "DescribeVerifyContent", "DescribeDcdnVerifyContent":
					return map[string]any{"Content": challenge, "RequestId": "challenge"}, nil
				case "VerifyDomainOwner", "VerifyDcdnDomainOwner":
					if params["VerifyType"] != "dnsCheck" {
						t.Fatal(params)
					}
					if rejected {
						return nil, errors.New("DomainOwnerVerifyFail")
					}
					return map[string]any{"Content": returned, "RequestId": "verify"}, nil
				}
				return nil, errors.New("ownership must not require registration")
			}), nil)
			c, e := p.DomainOwnershipChallenge(t.Context(), ref)
			if e != nil || c.Status != "challenge" || c.Content != challenge {
				t.Fatal(c, e)
			}
			result, e := p.VerifyDomainOwnership(t.Context(), ref, "dnsCheck")
			if e != nil || result.Status != "verified" {
				t.Fatal(result, e)
			}
			returned = challenge
			result, e = p.VerifyDomainOwnership(t.Context(), ref, "dnsCheck")
			if product == "cdn" && (e == nil || result.Status == "verified") {
				t.Fatal("CDN challenge was accepted as success")
			}
			if product == "dcdn" && (e != nil || result.Status != "verified") {
				t.Fatal("native DCDN verification rejected", e)
			}
			rejected = true
			result, e = p.VerifyDomainOwnership(t.Context(), ref, "dnsCheck")
			if e == nil || result.Status != "unconfirmed" {
				t.Fatal("cloud rejection ignored")
			}
			if _, e = p.VerifyDomainOwnership(t.Context(), ref, "other"); e == nil {
				t.Fatal("unsupported verifier accepted")
			}
		})
	}
}
func TestESASiteEnvironmentPromotionAndRollback(t *testing.T) {
	versions := []any{map[string]any{"SiteVersion": 0, "Status": "online"}, map[string]any{"SiteVersion": 3, "Status": "online", "ParentSiteVersion": 0}}
	env := func(name string, priority, version, prev int, prod bool) map[string]any {
		return map[string]any{"EnvironmentName": name, "Priority": priority, "SiteVersion": version, "PreSiteVersion": prev, "IsDefault": prod, "Rule": "true"}
	}
	dev, stage, prod := env("dev", 90, 3, 0, false), env("stage", 55, 0, -1, false), env("prod", 20, 0, -1, true)
	environments := []any{prod, dev, stage}
	p := newProvider(deliveryCaller(func(p, acct, reg, m string, q map[string]any) (map[string]any, error) {
		if p != "esa" || acct != "123" || reg != "" || scalar(q["SiteId"]) != "42" {
			t.Fatal(p, acct, reg, q)
		}
		if m == "ListEnvironments" {
			return map[string]any{"EnvironmentList": environments}, nil
		}
		if m == "ListVersions" {
			return map[string]any{"SiteVersionList": versions}, nil
		}
		return nil, errors.New("unexpected read")
	}), deliverySpecs())
	ref := cn.ResourceRef{Provider: "aliyun", Account: "123", Kind: "esa-environment", ID: "42/dev"}
	row := cn.Resource{Ref: ref, Fields: dev}
	next := ref
	next.ID = "42/stage"
	c := cn.Change{Action: "promote", Target: ref, Expect: []cn.Expectation{{Target: next, Field: "SiteVersion", Equals: 3}}}
	if _, e := versionGuard(t.Context(), p, c, &row); e != nil {
		t.Fatal(e)
	}
	out := cn.CloudResult{RequestID: "receipt"}
	if _, ok, e := versionObserved(t.Context(), p, c, out, &row); ok || e != nil {
		t.Fatal("premature promotion", e)
	}
	stage["SiteVersion"] = 3
	stage["PreSiteVersion"] = 0
	if _, ok, e := versionObserved(t.Context(), p, c, out, &row); !ok || e != nil {
		t.Fatal("promotion missed", e)
	}
	wrong := c
	wrong.Expect = []cn.Expectation{{Target: cn.ResourceRef{Provider: "aliyun", Account: "123", Kind: "esa-environment", ID: "42/prod"}, Field: "SiteVersion", Equals: 3}}
	if _, e := versionGuard(t.Context(), p, wrong, &row); e == nil {
		t.Fatal("skipped environment accepted")
	}
	row.Ref, row.Fields = next, stage
	c = cn.Change{Action: "rollback", Target: next, Expect: []cn.Expectation{{Target: next, Field: "SiteVersion", Equals: 0}}}
	if _, e := versionGuard(t.Context(), p, c, &row); e != nil {
		t.Fatal(e)
	}
	if _, ok, e := versionObserved(t.Context(), p, c, out, &row); ok || e != nil {
		t.Fatal("premature rollback", e)
	}
	stage["SiteVersion"] = 0
	if _, ok, e := versionObserved(t.Context(), p, c, out, &row); !ok || e != nil {
		t.Fatal("rollback to version zero missed", e)
	}
	ref.Kind, ref.ID = "esa-version", "42/0"
	if _, ok, e := versionObserved(t.Context(), p, cn.Change{Target: ref, Action: "clone"}, cn.CloudResult{ResourceID: "3"}, &cn.Resource{Ref: ref}); !ok || e != nil {
		t.Fatal("clone of version zero missing", e)
	}
}
