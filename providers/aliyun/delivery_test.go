package aliyun

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	cn "github.com/gatework/cloudnet"
)

func TestDeliverySensitiveProjectionsAndScope(t *testing.T) {
	p := newProvider(nil, deliverySpecs())
	parent := &cn.Resource{Ref: cn.ResourceRef{ID: "42", Kind: "esa-site"}}
	raw := map[string]any{"Id": "9", "Origins": []any{map[string]any{"Address": "origin.example.com", "AuthConf": map[string]any{"SecretKey": "never persist"}}}}
	row, _, err := p.project(p.byKind["esa-origin-pool"], "account", "", parent, raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := row.Fields["Origins"].([]any)[0].(map[string]any); len(got) != 1 || got["Address"] != "origin.example.com" {
		t.Fatal("origin authentication material leaked")
	}
	raw = map[string]any{"ConfigId": "7", "FunctionName": "l2_oss_key", "FunctionArgs": map[string]any{"FunctionArg": []any{map[string]any{"ArgName": "perm_private_oss_tbl", "ArgValue": "secret"}}}}
	row, _, err = p.project(p.byKind["cdn-config"], "account", "", parent, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(row.Fields["FunctionArgs"].(map[string]any)) != 0 {
		t.Fatal("unexpected secret function value")
	}
	if domainURLs(cn.ResourceRef{ID: "one.example"}, map[string]any{"ObjectPath": "https://one.example/a\nhttps://two.example/b"}) == nil {
		t.Fatal("cross-domain purge accepted")
	}
}

// Exercise public leaf identity, not PEM formatting, and keep the private key
// out of resource projections and cloud-side certificate readback.
func TestCertificateMaterialAndBindings(t *testing.T) {
	now := time.Now().UTC()
	key := func() *ecdsa.PrivateKey {
		v, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	ca := key()
	leafKey := key()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if e != nil {
		t.Fatal(e)
	}
	certDER, e := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, ca)
	if e != nil {
		t.Fatal(e)
	}
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, e := x509.MarshalECPrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	t.Setenv("CLOUDNET_TEST_PUBLIC", crt+caPEM)
	t.Setenv("CLOUDNET_TEST_KEY", keyPEM)
	c := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Kind: "cdn-domain", Account: "a", ID: "www.example.com"}, Action: "set-certificate", Parameters: map[string]any{"SSLProtocol": "on", "CertType": "upload", "SSLPub": "env:CLOUDNET_TEST_PUBLIC", "SSLPri": "env:CLOUDNET_TEST_KEY"}}
	if err := validateImport(c); err != nil {
		t.Fatal(err)
	}
	if _, err := publicChain(caPEM + crt); err == nil {
		t.Fatal("accepted reversed chain")
	}
	c.Target.ID = "not.example.com"
	if err := validateImport(c); err == nil {
		t.Fatal("accepted unrelated DNS name")
	}
	c.Target.ID = "www.example.com"
	t.Setenv("CLOUDNET_TEST_KEY", caPEM)
	if err := validateImport(c); err == nil {
		t.Fatal("accepted a certificate in place of private key")
	}
	t.Setenv("CLOUDNET_TEST_KEY", keyPEM)
	p := newProvider(nil, deliverySpecs())
	for _, product := range []string{"cdn", "dcdn"} {
		k := product + "-certificate-binding"
		source := "ServerCertificate"
		if product == "dcdn" {
			source = "SSLPub"
		}
		raw := map[string]any{"DomainName": c.Target.ID, "CertId": json.Number("9223372036854775806"), "CertType": "cas", "CertRegion": "cn-hangzhou", source: crt, "PrivateKey": keyPEM}
		row, links, err := p.project(p.byKind[k], "a", "", &cn.Resource{Ref: c.Target}, raw)
		if err != nil {
			t.Fatal(err)
		}
		if row.Fields["FingerprintSHA256"] != certFingerprint(crt) {
			t.Fatalf("%s certificate digest missing", k)
		}
		b, _ := json.Marshal(row)
		if bytes.Contains(b, []byte("BEGIN")) {
			t.Fatalf("PEM escaped %s projection", k)
		}
		found := false
		for _, l := range links {
			if l.Kind == "uses-certificate" && l.To.Account == "a" && l.To.Region == "cn-hangzhou" && l.To.ID == "9223372036854775806" {
				found = true
			}
		}
		if !found {
			t.Fatal("scoped CAS relation missing", links)
		}
	}
}

type deliveryDNS map[string]string

func (d deliveryDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	if n, ok := d[host]; ok {
		return n, nil
	}
	return "", &net.DNSError{IsNotFound: true}
}
func TestEdgeRetirementAndStructuredInputs(t *testing.T) {
	dns := deliveryDNS{"www.example": "old.canonical.", "old.edge": "old.canonical."}
	if _, e := retiredCNAME(t.Context(), dns, "www.example", "old.edge", nil); e == nil {
		t.Fatal("accepted active old CNAME chain")
	}
	dns["www.example"] = "new.edge."
	expected := []cn.Expectation{{Target: cn.ResourceRef{Kind: "dns-cname", ID: "www.example"}, Equals: "new.edge"}}
	if _, e := retiredCNAME(t.Context(), dns, "www.example", "old.edge", expected); e != nil {
		t.Fatal(e)
	}
	dns["www.example"] = "different.example"
	if _, e := retiredCNAME(t.Context(), dns, "www.example", "old.edge", expected); e == nil {
		t.Fatal("accepted the wrong cutover destination")
	}
	ref := cn.ResourceRef{Kind: "esa-record"}
	if validateDeliveryInput(ref.Kind, "set-origin", ref, map[string]any{"Data": map[string]any{"Value": "secret.example", "Certificate": "raw secret"}}) == nil {
		t.Fatal("arbitrary DNS data accepted")
	}
	if validateDeliveryInput("alb-listener", "create", ref, map[string]any{"DefaultActions": []any{map[string]any{"Type": "InsertHeader", "Secret": "x"}}}) == nil {
		t.Fatal("unbounded ALB header accepted")
	}
	if domainURLs(cn.ResourceRef{ID: "a.example"}, map[string]any{"ObjectPath": "https://a.example/index?x-oss-signature=test"}) == nil {
		t.Fatal("signed URL entered the plan")
	}
	r := cn.Resource{Ref: cn.ResourceRef{Kind: "esa-site"}, Fields: map[string]any{"SiteName": "one.example"}}
	if err := checkSiteURLs(&r, []any{"https://x.one.example/a"}, false); err != nil {
		t.Fatal(err)
	}
	if checkSiteURLs(&r, []any{"https://notone.example/a"}, false) == nil {
		t.Fatal("cross-site ESA purge accepted")
	}
}

type deliveryCaller func(product, account, region, method string, v map[string]any) (map[string]any, error)

func (c deliveryCaller) Call(_ context.Context, product, account, region, method string, v map[string]any) (map[string]any, error) {
	return c(product, account, region, method, v)
}
func TestShareVerifiesDifferentRecipientIdentityAndFingerprint(t *testing.T) {
	sourceID, destID := "1000000000000001", "1000000000000002"
	digest := strings.Repeat("f", 64)
	available := false
	makeReader := func(owner string) *Provider {
		return newProvider(deliveryCaller(func(product, account, region, method string, v map[string]any) (map[string]any, error) {
			if account != owner || product != "cas" || region != "cn-hangzhou" {
				t.Fatalf("wrong scope %s/%s/%s", account, product, region)
			}
			switch method {
			case "GetUserCertificateDetail":
				expectedID := "17"
				if owner == destID {
					expectedID = "932"
				}
				if v["CertFilter"] != true || scalar(v["CertId"]) != expectedID {
					t.Fatal("unexpected CAS read", v)
				}
				return map[string]any{"CertSha2": digest}, nil
			case "ListCertificates":
				rows := []any{}
				if available {
					rows = append(rows, map[string]any{"CertificateId": json.Number("932"), "CommonName": "www.example.com", "Serial": "04"})
				}
				return map[string]any{"CertificateList": rows, "TotalCount": len(rows)}, nil
			}
			return nil, fmt.Errorf("unexpected method %s", method)
		}), deliverySpecs())
	}
	source, dest := makeReader(sourceID), makeReader(destID)
	source.ShareAccount = func(id string) (*Provider, error) {
		if id != destID {
			t.Fatal(id)
		}
		return dest, nil
	}
	r := cn.Resource{Ref: cn.ResourceRef{Provider: "aliyun", Kind: "certificate", Account: sourceID, Region: "cn-hangzhou", ID: "17"}, State: "issued", Fields: map[string]any{"CertificateSource": "BUY", "CommonName": "www.example.com", "Serial": "04"}}
	c := cn.Change{Target: r.Ref, Action: "share", Parameters: map[string]any{"TargetUserId": destID}}
	if found, hit, e := shareAvailability(t.Context(), source, c, &r); e != nil || found || hit != digest {
		t.Fatalf("unexpected preflight %v %s %v", found, hit, e)
	}
	available = true
	handled, ok, e := deliveryTaskObserved(t.Context(), source, c, cn.CloudResult{RequestID: "request"}, &r)
	if e != nil || !handled || !ok {
		t.Fatalf("readback failed %v %v %v", handled, ok, e)
	}
	_, ok, e = deliveryTaskObserved(t.Context(), source, c, cn.CloudResult{}, &r)
	if e != nil || ok {
		t.Fatal("confirmed a share without its native receipt")
	}
	r.Fields["CertificateSource"] = "UPLOAD"
	if _, _, e = shareAvailability(t.Context(), source, c, &r); e == nil {
		t.Fatal("uploaded certificate accepted for sharing")
	}
}

func TestCreateUsesDetailedReadbackForZoneMappingsAndPendingSite(t *testing.T) {
	zones := []any{map[string]any{"ZoneId": "one", "VSwitchId": "vsw-one"}, map[string]any{"ZoneId": "two", "VSwitchId": "vsw-two"}}
	actual := []any{map[string]any{"ZoneId": "two", "VSwitchId": "vsw-two", "Status": "Active"}, map[string]any{"ZoneId": "one", "VSwitchId": "vsw-one", "Status": "Active"}}
	ref := cn.ResourceRef{Provider: "aliyun", Account: "123", Region: "cn-hangzhou", Kind: "alb", ID: "alb-new"}
	created := cn.Resource{Ref: ref, State: "Active"}
	c := cn.Change{Action: "create", Target: ref, Parameters: map[string]any{"VpcId": "vpc-1", "ZoneMappings": zones, "LoadBalancerBillingConfig": map[string]any{"PayType": "PostPay"}}}
	p := newProvider(deliveryCaller(func(_, _, _, m string, q map[string]any) (map[string]any, error) {
		if m != "GetLoadBalancerAttribute" || q["LoadBalancerId"] != "alb-new" {
			t.Fatal(m, q)
		}
		return map[string]any{"VpcId": "vpc-1", "ZoneMappings": actual, "LoadBalancerBillingConfig": map[string]any{"PayType": "PostPay"}}, nil
	}), deliverySpecs())
	out := cn.CloudResult{ResourceID: "alb-new"}
	_, ok, e := deliveryTaskObserved(t.Context(), p, c, out, &created)
	if !ok || e != nil {
		t.Fatalf("reordered readback including defaults failed %v", e)
	}
	actual[0].(map[string]any)["VSwitchId"] = "vsw-wrong"
	if _, ok, e = deliveryTaskObserved(t.Context(), p, c, out, &created); ok || e != nil {
		t.Fatal("wrong placement confirmed")
	}
	created.State = "Provisioning"
	if _, ok, _ = deliveryTaskObserved(t.Context(), p, c, out, &created); ok {
		t.Fatal("provisioning load balancer confirmed")
	}
	site := cn.Resource{Ref: cn.ResourceRef{Kind: "esa-site", ID: "1234"}, State: "pending", Fields: map[string]any{"SiteName": "example.com", "AccessType": "CNAME"}}
	c = cn.Change{Action: "create", Target: site.Ref, Parameters: map[string]any{"SiteName": "example.com", "AccessType": "CNAME"}}
	if _, ok, e = deliveryTaskObserved(t.Context(), p, c, cn.CloudResult{ResourceID: "1234"}, &site); !ok || e != nil {
		t.Fatal("registered ESA site cannot proceed to verification")
	}
	c.Action = "verify"
	if _, ok, e = deliveryObserved(t.Context(), p, c, cn.CloudResult{}, &site); ok || e != nil {
		t.Fatal("unactivated site confirmed active")
	}
}
func TestCacheWaitsForEverySubmittedURL(t *testing.T) {
	urls := []string{"https://www.example/a", "https://www.example/b"}
	second := "Refreshing"
	p := newProvider(deliveryCaller(func(_, _, _, method string, v map[string]any) (map[string]any, error) {
		if method != "DescribeRefreshTasks" {
			t.Fatal(method)
		}
		i := 0
		status := "Complete"
		if scalar(v["TaskId"]) == "11" {
			i = 1
			status = second
		}
		return map[string]any{"TotalCount": 1, "Tasks": map[string]any{"CDNTask": []any{map[string]any{"TaskId": scalar(v["TaskId"]), "ObjectPath": urls[i], "Status": status}}}}, nil
	}), deliverySpecs())
	r := cn.Resource{Ref: cn.ResourceRef{Provider: "aliyun", Account: "a", Kind: "cdn-domain", ID: "www.example"}}
	c := cn.Change{Target: r.Ref, Action: "purge", Parameters: map[string]any{"ObjectPath": strings.Join(urls, "\n")}}
	out := cn.CloudResult{ResourceID: "10,11"}
	if _, ok, e := verifyCache(t.Context(), p, c, out, &r); ok || e != nil {
		t.Fatal("incomplete batch confirmed", e)
	}
	second = "Complete"
	if _, ok, e := verifyCache(t.Context(), p, c, out, &r); !ok || e != nil {
		t.Fatal("complete batch missed", e)
	}
	second = "Failed"
	if _, ok, e := verifyCache(t.Context(), p, c, out, &r); ok || e == nil {
		t.Fatal("cache failure hidden")
	}
}
func TestDeploymentReadsContactAndResourceIdentities(t *testing.T) {
	contact := "4"
	p := newProvider(deliveryCaller(func(_, _, _, m string, _ map[string]any) (map[string]any, error) {
		switch m {
		case "DescribeDeploymentJob":
			return map[string]any{"CasContacts": []any{map[string]any{"Id": contact, "Email": "do-not-store@example.com"}}}, nil
		case "ListDeploymentJobCert":
			return map[string]any{"Data": []any{map[string]any{"CertId": "10"}}}, nil
		case "ListDeploymentJobResource":
			return map[string]any{"Data": []any{map[string]any{"Id": "20"}}}, nil
		}
		return nil, fmt.Errorf("unexpected method %s", m)
	}), deliverySpecs())
	r := cn.Resource{Ref: cn.ResourceRef{Kind: "certificate-deployment", ID: "17"}, Fields: map[string]any{"Name": "daily"}}
	c := cn.Change{Action: "update", Target: r.Ref, Parameters: map[string]any{"Name": "daily", "ContactIds": "4", "CertIds": "10", "ResourceIds": "20"}}
	if _, ok, e := deliveryTaskObserved(t.Context(), p, c, cn.CloudResult{}, &r); !ok || e != nil {
		t.Fatal("cannot verify deployment config", e)
	}
	contact = "5"
	if _, ok, e := deliveryTaskObserved(t.Context(), p, c, cn.CloudResult{}, &r); ok || e != nil {
		t.Fatal("wrong notification target confirmed", e)
	}
}

func TestListenerHealthRequiresExplicitHealthyEvidence(t *testing.T) {
	p := newProvider(nil, deliverySpecs())
	for _, tc := range []struct {
		name    string
		group   map[string]any
		healthy bool
	}{{"explicit empty", map[string]any{"HeathCheckEnabled": true, "NonNormalServers": []any{}}, true}, {"missing", map[string]any{"HeathCheckEnabled": true}, false}, {"disabled", map[string]any{"HeathCheckEnabled": false, "NonNormalServers": []any{}}, false}} {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]any{"ListenerId": "l", "ServerGroupInfos": []any{tc.group}}
			row, _, e := p.project(p.byKind["nlb-listener-health"], "a", "cn-hangzhou", nil, raw)
			if e != nil {
				t.Fatal(e)
			}
			n, ok := row.Fields["UnhealthyMemberCount"]
			if ok != tc.healthy || ok && n != 0 {
				t.Fatal("unexpected health evidence", row.Fields)
			}
			g := objectsOf(row.Fields["ServerGroupInfos"])[0]
			if _, present := g["NonNormalServers"]; present != (tc.group["NonNormalServers"] != nil) {
				t.Fatal("missing list changed meaning")
			}
		})
	}
}
