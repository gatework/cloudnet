package aliyun

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	cn "github.com/gatework/cloudnet"
)

func TestPackageOrderCSRIdentity(t *testing.T) {
	p := newProvider(nil, deliverySpecs())
	ref := cn.ResourceRef{Provider: "aliyun", Account: "a", Region: "cn-hangzhou", Kind: "certificate-order", ID: "planned"}
	c := cn.Change{Target: ref, Action: "request", Parameters: map[string]any{"ProductCode": "example"}}
	if _, _, err := p.action(c); err == nil {
		t.Fatal("accepted request without domain or CSR")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "NAME.example", Organization: []string{"private-contact"}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	material := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	t.Setenv("CLOUDNET_PACKAGE_CSR", string(material))
	c.Parameters["Csr"] = "env:CLOUDNET_PACKAGE_CSR"
	if _, _, err := p.action(c); err != nil {
		t.Fatal(err)
	}
	if err := validateImport(c); err != nil {
		t.Fatal(err)
	}
	row := &cn.Resource{Ref: ref, State: "CHECKING", Fields: map[string]any{"ProductCode": "example"}}
	row.Ref.ID = "91"
	for _, tc := range []struct {
		reported, explicit string
		ok                 bool
	}{
		{"name.example", "", true}, {"unrelated.example", "", false}, {"", "", false},
		{"name.example", "domain-overridden-by-csr.example", true},
		{"other.example,name.example", "name.example,other.example", true},
		{"name.example", "name.example,other.example", false},
	} {
		row.Fields["Domain"] = tc.reported
		delete(c.Parameters, "Domain")
		if tc.explicit != "" {
			c.Parameters["Domain"] = tc.explicit
		}
		handled, verified, err := verifyCreate(t.Context(), p, c, cn.CloudResult{ResourceID: "91"}, row)
		if !handled || verified != tc.ok || err != nil {
			t.Fatal(tc, handled, verified, err)
		}
	}
	delete(c.Parameters, "Domain")
	row.State = "ISSUED"
	row.Fields["Domain"] = ""
	row.Fields["CommonName"] = "NAME.example"
	row.Fields["Sans"] = "name.example"
	if _, ok, err := verifyCreate(t.Context(), p, c, cn.CloudResult{ResourceID: "91"}, row); !ok || err != nil {
		t.Fatal(ok, err)
	}
	der[len(der)-1] ^= 1
	t.Setenv("CLOUDNET_PACKAGE_CSR", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err := validateImport(c); err == nil || strings.Contains(err.Error(), "private-contact") || strings.Contains(err.Error(), "BEGIN") {
		t.Fatal("failed to reject corrupted CSR privately", err)
	}
}

func TestESACacheRejectsEmptyOrMalformedTargets(t *testing.T) {
	for _, action := range []string{"preload", "purge"} {
		for _, value := range []any{nil, []any{}, []string{}, "https://site.example/x", []any{42}, []any{""}, []any{"https:///asset"}, []any{"https:asset"}, []any{"https://:443/x"}, []any{"https://[abc]/x"}, []any{"https://site.example:99999/x"}, []any{"https://site.example/x?bad=%aa%"}, []any{"https://site.example/a b"}, []any{"https://user@site.example/a"}, []any{"https://site.example/a?token=secret"}} {
			m := map[string]any{"Content": value}
			if action == "purge" {
				m = map[string]any{"Type": "file", "Content": map[string]any{"Files": value}}
			}
			if err := validateESACacheShape(action, m); err == nil {
				t.Fatalf("%s accepted %#v", action, value)
			}
		}
		values := []string{"https://site.example:443/assets/a%20b?version=2"}
		m := map[string]any{"Content": values}
		if action == "purge" {
			m = map[string]any{"Type": "file", "Content": map[string]any{"Files": values}}
		}
		if err := validateESACacheShape(action, m); err != nil {
			t.Fatal(err)
		}
	}
}

func TestESACacheGoStringListVerifiesEachTarget(t *testing.T) {
	urls := []string{"https://assets.example.test/one", "https://assets.example.test/two"}
	reportBoth := false
	p := newProvider(deliveryCaller(func(_, _, _, method string, _ map[string]any) (map[string]any, error) {
		switch method {
		case "GetPurgeQuota":
			return map[string]any{"Quota": 2, "Usage": 0}, nil
		case "DescribePreloadTasks", "DescribePurgeTasks":
			rows := []any{map[string]any{"TaskId": "23", "Content": urls[0], "Status": "success"}}
			if reportBoth {
				rows = append(rows, map[string]any{"TaskId": "23", "Content": urls[1], "Status": "success"})
			}
			return map[string]any{"Tasks": rows, "TotalCount": len(rows)}, nil
		}
		return nil, fmt.Errorf("unexpected method %s", method)
	}), deliverySpecs())
	site := cn.Resource{Ref: cn.ResourceRef{Provider: "aliyun", Account: "a", Kind: "esa-site", ID: "15"}, Fields: map[string]any{"SiteName": "example.test"}}
	for _, a := range []string{"purge", "preload"} {
		m := map[string]any{"Content": urls}
		if a == "purge" {
			m = map[string]any{"Type": "file", "Content": map[string]any{"Files": urls}}
		}
		c := cn.Change{Action: a, Target: site.Ref, Parameters: m}
		if _, err := edgeQuota(t.Context(), p, c, &site); err != nil {
			t.Fatal(a, err)
		}
		for _, all := range []bool{false, true} {
			reportBoth = all
			_, verified, err := verifyCache(t.Context(), p, c, cn.CloudResult{ResourceID: "23"}, &site)
			if err != nil || verified != all {
				t.Fatal(a, all, verified, err)
			}
		}
	}
}
