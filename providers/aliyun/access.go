package aliyun

import (
	_ "embed"
	"encoding/json"
	"slices"

	cn "github.com/gatework/cloudnet"
)

// APIAccess describes the native method, SDK and RAM permissions for an operation.
type APIAccess = cn.APIAccess

type productAccess struct {
	SDKModule, SDKVersion string
	Product               string
	Version               string
	Methods               map[string][]string
	Required              map[string][]string
}

//go:embed access.json
var metadata []byte

var productPermissions = func() map[string]productAccess {
	var products map[string]productAccess
	if err := json.Unmarshal(metadata, &products); err != nil {
		panic(err)
	}
	return products
}()

func accessFor(product, method string) APIAccess {
	p := productPermissions[product]
	return APIAccess{Product: product, Method: method, RequiredParameters: slices.Clone(p.Required[method]), AuthorizationSystem: "RAM", SDKVersion: p.SDKVersion, SDKModule: p.SDKModule, Documentation: "https://api.aliyun.com/api/" + p.Product + "/" + p.Version + "/" + method, Permissions: slices.Clone(p.Methods[method])}
}

// Additional read calls used by product readback beyond the kind's own inventory.
func additionalReadbackAPIs(kind, action string) []APIAccess {
	var out []APIAccess
	add := func(product, method string) { out = append(out, accessFor(product, method)) }
	switch kind + "/" + action {
	case "esa-record/create", "esa-record/update", "esa-record/set-origin":
		add("esa", "GetRecord")
	case "certificate-order/renew-package-order":
		add("cas", "DescribeCertificateState")
		add("cas", "DescribePackageState")
		add("cas", "ListUserCertificateOrder")
	case "certificate-instance/prepare-application", "certificate-instance/apply-certificate":
		add("cas", "GetInstanceDetail")
		if action == "apply-certificate" {
			add("cas", "ListCertificates")
		}
	case "vpc-firewall/create":
		add("cloudfw", "DescribeTrFirewallsV2Detail")
	case "basic-cen-firewall/create", "basic-cen-firewall/switch":
		add("cloudfw", "DescribeVpcFirewallCenDetail")
	case "nat-firewall/create":
		add("vpc", "DescribeVSwitches")
	case "nat-firewall/switch":
		add("cloudfw", "DescribeSecurityProxyResources")
	case "nat-gateway/precheck-firewall":
		add("cloudfw", "DescribeNatFirewallPrecheckDetail")
	}
	return out
}

// Replay references name the focused test that checks this particular business
// action. Other catalog entries have SDK contract evidence only.
func actionEvidence(kind, name string) cn.CapabilityEvidence {
	replay := map[string]string{
		"certificate-instance/apply-certificate": "TestCertificateInstanceApplicationExcludesOldIssuanceAndSecrets",
		"certificate-order/renew-package-order":  "TestCertificateRenewalRequiresPrepaidOrderAndBindsReturnedOrder",
		"esa-environment/promote":                "TestESASiteEnvironmentPromotionAndRollback",
		"esa-environment/rollback":               "TestESASiteEnvironmentPromotionAndRollback",
		"certificate/share":                      "TestShareVerifiesDifferentRecipientIdentityAndFingerprint",
		"tr-vpc-attachment/create":               "TestNetworkAttachmentVerifiesZoneSetAndReadyState",
		"nat-gateway/precheck-firewall":          "TestNATFirewallPrecheckRejectsStaleObservation",
		"nat-firewall/switch":                    "TestNetworkNATRouteSelection",
		"alb/create":                             "TestCreateUsesDetailedReadbackForZoneMappingsAndPendingSite",
		"esa-site/create":                        "TestCreateUsesDetailedReadbackForZoneMappingsAndPendingSite",
		"certificate-deployment/create":          "TestDeploymentReadsContactAndResourceIdentities",
		"route-entry/change-next-hop":            "TestSignedRouteChangeRecovery",
	}
	return cn.CapabilityEvidence{ContractTest: "TestProductContracts", ReplayTest: replay[kind+"/"+name], Live: "unverified"}
}
