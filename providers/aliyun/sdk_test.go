package aliyun

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	cn "github.com/gatework/cloudnet"
)

// Exercise the actual generated VPC client and signed HTTP transport. All
// requests terminate on this test listener; the credentials are placeholders.
func TestSDKTransportIntoSQLite(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-acs-action") != "DescribeVpcs" || r.Header.Get("Authorization") == "" {
			t.Errorf("unexpected unsigned call: %s", r.Header.Get("x-acs-action"))
		}
		if r.URL.Query().Get("RegionId") != "cn-hangzhou" {
			t.Errorf("scope missing: %s", r.URL.RawQuery)
		}
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"RequestId":"trace-1","TotalCount":1,"PageNumber":1,"PageSize":50,"Vpcs":{"Vpc":[{"VpcId":"vpc-a","VpcName":"primary","Status":"Available","CidrBlock":"10.0.0.0/16"}]}}`)
	}))
	defer server.Close()
	t.Setenv("CLOUDNET_TEST_KEY", "example")
	t.Setenv("CLOUDNET_TEST_SECRET", "example-secret")
	sdk, e := NewSDK(Profile{Account: "owner", Regions: []string{"cn-hangzhou"}, AccessKeyEnv: "CLOUDNET_TEST_KEY", SecretKeyEnv: "CLOUDNET_TEST_SECRET"})
	if e != nil {
		t.Fatal(e)
	}
	cfg := sdk.config("cn-hangzhou").SetEndpoint(strings.TrimPrefix(server.URL, "http://")).SetProtocol("HTTP")
	client, e := newClient("vpc", cfg)
	if e != nil {
		t.Fatal(e)
	}
	sdk.verified = true
	sdk.clients[[2]string{"vpc", "cn-hangzhou"}] = client
	p := New(sdk)
	ctx := context.Background()
	s, e := p.Discover(ctx, "owner", []string{"cn-hangzhou"}, []string{"vpc"})
	if e != nil || len(s.Resources) != 1 || s.Coverage[0].Status != "complete" {
		t.Fatalf("discovery %v %+v", e, s)
	}
	db, e := cn.Open(t.TempDir() + "/state.db")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	id, e := db.SaveSnapshot(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := db.Ledger(ctx, id)
	if e != nil || len(rows) != 1 || rows[0].Resource.Name != "primary" || count.Load() != 1 {
		t.Fatalf("rows %v %v calls=%d", rows, e, count.Load())
	}
	if _, e = sdk.Call(ctx, "vpc", "other", "cn-hangzhou", "DescribeVpcs", nil); e == nil || count.Load() != 1 {
		t.Fatal("cross-account call was not rejected locally")
	}
}

type fakeCalls func(context.Context, string, string, string, string, map[string]any) (map[string]any, error)

func (f fakeCalls) Call(ctx context.Context, p, a, r, m string, params map[string]any) (map[string]any, error) {
	return f(ctx, p, a, r, m, params)
}
func TestRepeatedPageDoesNotEstablishAbsence(t *testing.T) {
	caller := fakeCalls(func(context.Context, string, string, string, string, map[string]any) (map[string]any, error) {
		return map[string]any{"TotalCount": json.Number("2"), "Vpcs": map[string]any{"Vpc": []any{map[string]any{"VpcId": "vpc-1"}}}}, nil
	})
	p := New(caller)
	s, e := p.Discover(t.Context(), "a", []string{"r"}, []string{"vpc"})
	if e != nil || len(s.Coverage) != 1 || s.Coverage[0].Status != "partial" {
		t.Fatalf("expected partial coverage: %v %+v", e, s)
	}
}

func TestNativeVerificationRequiresScopedEvidence(t *testing.T) {
	spec := Spec{Kind: "test", Product: "vpc", List: "Read", Items: "Rows", ID: "Id", Page: "single", Actions: []Action{{Name: "submit", Method: "Write", Mode: "task"}}}
	fake := fakeCalls(func(context.Context, string, string, string, string, map[string]any) (map[string]any, error) {
		return map[string]any{"Rows": []any{map[string]any{"Id": "one"}}}, nil
	})
	p := newProvider(fake, []Spec{spec})
	ref := cn.ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "test", ID: "one"}
	c := cn.Change{Action: "submit", Target: ref, Expect: []cn.Expectation{{Target: ref}}}
	if ok, e := p.Observe(t.Context(), c, cn.CloudResult{RequestID: "receipt"}); ok || e != nil {
		t.Fatalf("receipt replaced verification: %v %v", ok, e)
	}
	if ok, e := p.CheckExpectation(t.Context(), cn.Expectation{Target: ref, Field: "missing"}); ok || e != nil {
		t.Fatalf("absent field proved a null: %v %v", ok, e)
	}
	c.Target.Project = "other"
	if e := p.ValidateChange(c); e == nil {
		t.Fatal("accepted unsupported cloud identity scope")
	}
}

func TestProductRepositoryScopes(t *testing.T) {
	specs := []Spec{{Kind: "network", Product: "vpc", List: "Read", Items: "Rows", ID: "Id", Page: "single"}, {Kind: "certificate", Product: "cas", List: "Read", Items: "Rows", ID: "Id", Page: "single"}}
	fake := fakeCalls(func(_ context.Context, product, _, region, _ string, _ map[string]any) (map[string]any, error) {
		if product == "cas" && region != "cn-hangzhou" || product == "vpc" && region != "cn-shanghai" {
			t.Fatalf("bad %s region %s", product, region)
		}
		return map[string]any{"Rows": []any{}}, nil
	})
	s, e := newProvider(fake, specs).Inventory(t.Context(), "a", []string{"cn-shanghai"}, []string{"cn-hangzhou"}, nil)
	if e != nil || len(s.Coverage) != 2 {
		t.Fatalf("%v %+v", e, s)
	}
}

func TestCapabilityInspectionCannotChangeValidation(t *testing.T) {
	p := New(&SDK{})
	for _, kind := range p.Capabilities() {
		if kind.Kind != "vswitch" {
			continue
		}
		for _, action := range kind.Actions {
			if action.Name != "create" {
				continue
			}
			if len(action.Access.RequiredParameters) == 0 || len(action.Inputs) == 0 {
				t.Fatal("missing native contract")
			}
			required, input := action.Access.RequiredParameters[0], action.Inputs[0]
			action.Access.RequiredParameters[0], action.Inputs[0] = "foreign", "foreign"
			if productPermissions["vpc"].Required["CreateVSwitch"][0] != required {
				t.Fatal("capability result altered native API validation")
			}
			for _, spec := range p.byKind["vswitch"].Actions {
				if spec.Name == "create" && spec.Inputs[0] != input {
					t.Fatal("capability result altered provider input permissions")
				}
			}
			return
		}
	}
	t.Fatal("missing vswitch/create")
}
