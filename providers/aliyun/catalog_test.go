package aliyun

import (
	"reflect"
	"strings"
	"testing"

	alb "github.com/alibabacloud-go/alb-20200616/v2/client"
	cas "github.com/alibabacloud-go/cas-20200407/v4/client"
	cbn "github.com/alibabacloud-go/cbn-20170912/v2/client"
	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	fw "github.com/alibabacloud-go/cloudfw-20171207/v12/client"
	dcdn "github.com/alibabacloud-go/dcdn-20180115/v4/client"
	esa "github.com/alibabacloud-go/esa-20240910/v3/client"
	nlb "github.com/alibabacloud-go/nlb-20220430/v4/client"
	slb "github.com/alibabacloud-go/slb-20140515/v4/client"
	vpc "github.com/alibabacloud-go/vpc-20160428/v7/client"

	cn "github.com/gatework/cloudnet"
)

func deref(t reflect.Type) reflect.Type {
	for t != nil && (t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice) {
		t = t.Elem()
	}
	return t
}
func sdkField(t reflect.Type, path string) reflect.Type {
	t = deref(t)
	if path == "." || path == "" {
		return t
	}
	for key := range strings.SplitSeq(path, ".") {
		if t == nil || t.Kind() != reflect.Struct {
			return nil
		}
		f, ok := t.FieldByName(key)
		if !ok {
			return nil
		}
		t = deref(f.Type)
	}
	return t
}

// Every catalogued action and projected path must exist in the exact SDK build.
func TestProductContracts(t *testing.T) {
	clients := map[string]any{"alb": &alb.Client{}, "cas": &cas.Client{}, "cbn": &cbn.Client{}, "cdn": &cdn.Client{}, "cloudfw": &fw.Client{}, "dcdn": &dcdn.Client{}, "esa": &esa.Client{}, "nlb": &nlb.Client{}, "slb": &slb.Client{}, "vpc": &vpc.Client{}}
	specs := append(networkSpecs(), deliverySpecs()...)
	seen := map[string]bool{}
	for _, s := range specs {
		if seen[s.Kind] {
			t.Errorf("duplicate resource kind %s", s.Kind)
		}
		seen[s.Kind] = true
		sdkMethod := func(product, method string) (reflect.Type, bool) {
			metadata := accessFor(product, method)
			if metadata.SDKVersion == "" || metadata.SDKModule == "" || !strings.Contains(metadata.Documentation, "/"+method) || len(metadata.Permissions) == 0 {
				t.Errorf("%s.%s lacks pinned SDK or published API access metadata", product, method)
			}
			m, ok := reflect.ValueOf(clients[product]).Type().MethodByName(method + "WithContext")
			if !ok {
				t.Errorf("%s: SDK %s.%s missing", s.Kind, product, method)
				return nil, false
			}
			return m.Type, true
		}
		checkInputs := func(m reflect.Type, method string, paths []string) {
			for _, key := range paths {
				if key == "" {
					continue
				}
				if m.NumIn() != 4 || sdkField(m.In(2), key) == nil {
					t.Errorf("%s.%s: SDK input %s missing", s.Kind, method, key)
				}
			}
		}
		m, ok := sdkMethod(s.Product, s.List)
		if !ok {
			continue
		}
		request := []string{s.RegionParam, s.SizeParam, s.ParentParam, s.PageParam}
		for k := range s.Defaults {
			request = append(request, k)
		}
		for _, v := range s.Variants {
			for k := range v {
				request = append(request, k)
			}
		}
		switch s.Page {
		case "number":
			request = append(request, withDefault(s.PageParam, "PageNumber"))
		case "token":
			request = append(request, withDefault(s.PageParam, "NextToken"))
		case "single":
		default:
			t.Errorf("%s: unrecognized pagination %q", s.Kind, s.Page)
		}
		checkInputs(m, s.List, request)
		body := sdkField(m.Out(0), "Body")
		var end string
		switch s.Page {
		case "number":
			end = withDefault(s.Total, "TotalCount")
		case "token":
			end = withDefault(s.Next, "NextToken")
		}
		if end != "" && sdkField(body, end) == nil {
			t.Errorf("%s.%s: SDK pagination response %s missing", s.Kind, s.List, end)
		}
		item := sdkField(body, s.Items)
		if item == nil {
			t.Errorf("%s.%s: collection %s missing", s.Kind, s.List, s.Items)
			continue
		}
		paths := []string{s.Name, s.State}
		if s.Project == nil {
			paths = append(paths, strings.Split(s.ID, ",")...)
		}
		for _, path := range s.Fields {
			paths = append(paths, path)
		}
		for _, l := range s.Links {
			paths = append(paths, l.Path)
		}
		for _, k := range paths {
			if k != "" && sdkField(item, k) == nil {
				t.Errorf("%s.%s: response field %s missing", s.Kind, s.List, k)
			}
		}
		actions := map[string]bool{}
		for _, a := range s.Actions {
			if actions[a.Name] {
				t.Errorf("%s duplicate action %s", s.Kind, a.Name)
			}
			actions[a.Name] = true
			am, ok := sdkMethod(withDefault(a.Product, s.Product), a.Method)
			if !ok {
				continue
			}
			keys := []string{a.RegionParam, a.TargetParam, a.TokenParam}
			keys = append(keys, a.Inputs...)
			keys = append(keys, a.Secrets...)
			checkInputs(am, a.Method, keys)
			required, declared := productPermissions[withDefault(a.Product, s.Product)].Required[a.Method]
			if !declared {
				t.Errorf("%s/%s lacks a required-parameter metadata entry", s.Kind, a.Name)
			}
			checkInputs(am, a.Method, required)
			checkActionRequest(t, s, a, am.In(2))
			if a.ResultID != "" && sdkField(am.Out(0), "Body."+a.ResultID) == nil {
				t.Errorf("%s.%s: SDK result identity %s missing", s.Kind, a.Method, a.ResultID)
			}
		}
	}
}

// The catalog lists writes by operator intent. Exercise each intent through the
// actual request builder so a composite identity cannot mask an unavailable input.
func checkActionRequest(t *testing.T, s Spec, a Action, model reflect.Type) {
	t.Helper()
	ref := cn.ResourceRef{Provider: "aliyun", Account: "123456789", Region: "cn-hangzhou", Kind: s.Kind, ID: "101"}
	if s.Global {
		ref.Region = ""
	}
	switch s.Kind {
	case "clb-listener":
		protocol := "HTTPS"
		for _, p := range []string{"HTTP", "HTTPS", "TCP", "UDP"} {
			if strings.HasSuffix(a.Name, "-"+strings.ToLower(p)) {
				protocol = p
			}
		}
		ref.ID = "lb-demo/" + protocol + "/443"
	case "esa-certificate", "esa-environment", "esa-cache-rule", "esa-origin-rule", "esa-origin-pool":
		ref.ID = "101/42"
	case "esa-version":
		ref.ID = "101/0"
	case "esa-version-cache-rule", "esa-version-origin-rule":
		ref.ID = "101/0/42"
	}
	product := withDefault(a.Product, s.Product)
	change := cn.Change{Target: ref, Action: a.Name, Parameters: map[string]any{}}
	for _, key := range a.Inputs {
		field, ok := model.Elem().FieldByName(key)
		if !ok {
			continue // checkInputs prints the native field mismatch.
		}
		change.Parameters[key] = contractValue(field.Type)
	}
	for _, key := range a.Secrets {
		change.Parameters[key] = "env:EXAMPLE"
	}
	// Preflight has no idempotency token; execution receives one. Both requests
	// must satisfy native required fields through the same argument builder.
	for _, token := range []string{"", "reviewed-request"} {
		params, err := requestParameters(change, a, token, false)
		if err == nil {
			err = requiredParameters(product, a.Method, params)
		}
		if err == nil {
			_, err = decodeRequest(model, params)
		}
		if err != nil {
			t.Errorf("%s/%s via %s.%s: %v", s.Kind, a.Name, product, a.Method, err)
			return
		}
	}
}
func contractValue(typ reflect.Type) any {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch v := reflect.Zero(typ); {
	case v.CanInt() || v.CanUint() || v.CanFloat():
		return 1
	case v.Kind() == reflect.Slice:
		return []any{contractValue(typ.Elem())}
	case v.Kind() == reflect.String:
		return "sample"
	case v.Kind() == reflect.Bool:
		return true
	case v.Kind() == reflect.Struct || v.Kind() == reflect.Map:
		return map[string]any{}
	}
	panic("unsupported SDK request type " + typ.String())
}

func TestConditionalWriteParameters(t *testing.T) {
	p := New(&SDK{})
	validate := func(kind, action, id string, params map[string]any, want bool) {
		t.Helper()
		s := p.byKind[kind]
		ref := cn.ResourceRef{Provider: "aliyun", Account: "100", Region: "cn-hangzhou", Kind: kind, ID: id}
		if s.Global {
			ref.Region = ""
		}
		err := p.ValidateChange(cn.Change{Target: ref, Action: action, Parameters: params})
		if (err == nil) != want {
			t.Errorf("%s/%s %v: %v", kind, action, params, err)
		}
	}
	for _, proto := range []string{"HTTP", "HTTPS", "TCP", "UDP"} {
		params := map[string]any{"LoadBalancerId": "lb-demo", "ListenerPort": 443, "Bandwidth": -1}
		if proto == "HTTPS" {
			params["ServerCertificateId"] = "cert-id"
		}
		id, action := "lb-demo/"+proto+"/443", "create-"+strings.ToLower(proto)
		if proto == "HTTP" || proto == "HTTPS" {
			params["VServerGroupId"] = "group"
			validate("clb-listener", action, id, params, false)
			params["HealthCheck"] = "on"
			delete(params, "VServerGroupId")
		}
		validate("clb-listener", action, id, params, false)
		params["BackendServerPort"] = 80
		validate("clb-listener", action, id, params, true)
		delete(params, "BackendServerPort")
		params["VServerGroupId"] = "group"
		validate("clb-listener", action, id, params, true)
	}
	args := map[string]any{"CenId": "c", "TransitRouterId": "tr", "RouteMode": "manual", "FirewallVpcId": "vpc", "FirewallVswitchId": "vs", "TrAttachmentMasterZone": "a"}
	validate("vpc-firewall", "create", "new", args, false)
	args["TrAttachmentSlaveZone"] = "b"
	validate("vpc-firewall", "create", "new", args, true)
	for _, mode := range []string{"managed", "semi-managed"} {
		m := map[string]any{"CenId": "c", "TransitRouterId": "tr", "RouteMode": mode}
		validate("vpc-firewall", "create", "new", m, false)
		m["FirewallVpcCidr"] = "192.0.2.0/24"
		validate("vpc-firewall", "create", "new", m, true)
	}
	candidates := []any{map[string]any{"CandidateId": "vpc-1", "CandidateType": "VPC"}}
	policy := map[string]any{"FirewallId": "fw", "PolicyType": "one_to_one", "SrcCandidateList": candidates}
	validate("vpc-firewall-diversion", "create", "new", policy, false)
	policy["DestCandidateList"] = []any{map[string]any{"CandidateId": "vpc-2", "CandidateType": "VPC"}}
	validate("vpc-firewall-diversion", "create", "new", policy, true)
	validate("vpc-firewall", "update", "vfw-1", nil, false)
	validate("vpc-firewall", "update", "vfw-1", map[string]any{"FirewallName": "new name"}, true)
	validate("esa-record", "update", "101", map[string]any{"Ttl": 300}, false)
	validate("esa-record", "update", "101", map[string]any{"Ttl": 300, "Data": map[string]any{"Value": "backend.example.test"}}, true)
	validate("esa-environment", "set-filter", "101/stage", map[string]any{"Rule": "true"}, false)
	validate("esa-environment", "set-filter", "101/stage", map[string]any{"Rule": "true", "ReadOnly": false}, true)
}

func TestTTLUpdatePreservesOriginAndEnvironmentFilterPreservesMode(t *testing.T) {
	record := map[string]any{"RecordId": int64(42), "Ttl": 300, "RecordSourceType": "Domain", "Data": map[string]any{"Value": "old.example.test"}}
	p := New(deliveryCaller(func(_, _, _, method string, params map[string]any) (map[string]any, error) {
		switch method {
		case "GetRecord":
			return map[string]any{"RecordModel": record}, nil
		case "ListVersions":
			return map[string]any{"SiteVersionList": []any{}}, nil
		case "ListEnvironments":
			return map[string]any{"EnvironmentList": []any{}}, nil
		}
		t.Fatalf("unexpected method %s", method)
		return nil, nil
	}))
	c := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Account: "a", Kind: "esa-record", ID: "42"}, Action: "update", Parameters: map[string]any{"Ttl": 300, "Data": map[string]any{"Value": "old.example.test"}}}
	s, a, err := p.action(c)
	if err != nil {
		t.Fatal(err)
	}
	r := &cn.Resource{Ref: c.Target}
	if _, err = deliveryGuard(t.Context(), p, c, s, a, r); err != nil {
		t.Fatal(err)
	}
	if ok, verified, err := deliveryObserved(t.Context(), p, c, cn.CloudResult{RequestID: "r"}, r); !ok || !verified || err != nil {
		t.Fatal(ok, verified, err)
	}
	record["Data"] = map[string]any{"Value": "different.example.test"}
	if _, err = deliveryGuard(t.Context(), p, c, s, a, r); err == nil {
		t.Fatal("TTL request could overwrite the changed origin")
	}
	if _, verified, _ := deliveryObserved(t.Context(), p, c, cn.CloudResult{}, r); verified {
		t.Fatal("TTL verified against different origin")
	}
	c.Target.Kind, c.Target.ID, c.Action = "esa-environment", "101/stage", "set-filter"
	c.Parameters = map[string]any{"Rule": "true", "ReadOnly": false}
	r = &cn.Resource{Ref: c.Target, Fields: map[string]any{"IsDefault": false, "ReadOnly": false}}
	if _, err = versionGuard(t.Context(), p, c, r); err != nil {
		t.Fatal(err)
	}
	r.Fields["ReadOnly"] = true
	if _, err = versionGuard(t.Context(), p, c, r); err == nil {
		t.Fatal("filter update could change the observed read-only mode")
	}
}
