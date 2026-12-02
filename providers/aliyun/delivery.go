// Product specifications for certificate authorities, load balancers and edge networks.
package aliyun

import (
	"fmt"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func deliverySpecs() []Spec {
	specs := appNetworkSpecs("alb")
	specs = append(specs, appNetworkSpecs("nlb")...)
	specs = append(specs, classicSpecs()...)
	specs = append(specs, certificateSpecs()...)
	specs = append(specs, edgeDomainSpecs("cdn")...)
	specs = append(specs, edgeDomainSpecs("dcdn")...)
	edgeSites := esaSpecs()
	specs = append(specs, edgeSites...)
	specs = append(specs, esaVersionSpecs(edgeSites)...)
	for i := range specs {
		s := &specs[i]
		for j := range s.Actions {
			a := &s.Actions[j]
			if a.Mode == "create" {
				if a.Match == nil {
					a.Match = map[string]string{}
				}
				for _, k := range a.Inputs {
					if _, ok := s.Fields[k]; ok {
						a.Match[k] = k
					}
				}
			}
			if a.Mode != "delete" {
				base := a.Validate
				kind, name := s.Kind, a.Name
				a.Validate = func(r cn.ResourceRef, v map[string]any) error {
					if base != nil {
						if err := base(r, v); err != nil {
							return err
						}
					}
					if err := validateDeliveryInput(kind, name, r, v); err != nil {
						return err
					}
					return nil
				}
			}
		}
	}
	return specs
}

// Keep the field allowlist adjacent to the product contract. A:B exposes B as A.
func deliveryFields(list string) map[string]string {
	fields := make(map[string]string)
	for _, item := range strings.Fields(list) {
		key, path, _ := strings.Cut(item, ":")
		if path == "" {
			path = key
		}
		fields[key] = path
	}
	return fields
}
func deliveryAction(name, method, mode, target, result, inputs string) Action {
	return Action{Name: name, Method: method, Mode: mode, TargetParam: target, ResultID: result, Inputs: strings.Fields(inputs)}
}
func deliveryUpdate(method, target, attrs string) Action {
	a := deliveryAction("update", method, "update", target, "", attrs)
	a.Match = deliveryFields(attrs)
	return a
}
func nativeActions(product string, actions ...Action) []Action {
	for i := range actions {
		if product == "slb" || product == "nlb" {
			actions[i].RegionParam = "RegionId"
		}
		if product == "alb" || product == "nlb" {
			actions[i].TokenParam = "ClientToken"
		}
	}
	return actions
}
func protos(protocols ...string) func(cn.Resource) bool {
	return func(r cn.Resource) bool {
		v, _ := r.Fields["ListenerProtocol"].(string)
		for _, p := range protocols {
			if strings.EqualFold(v, p) {
				return true
			}
		}
		return false
	}
}
func dependentID(r *cn.Resource, parent *cn.Resource, _ map[string]any) []cn.Relation {
	if parent != nil {
		r.Ref.ID = parent.Ref.ID + "/" + r.Ref.ID
	}
	return nil
}
func parentCertificateLink(r *cn.Resource, parent *cn.Resource, raw map[string]any) []cn.Relation {
	dependentID(r, parent, raw)
	native, _ := r.Fields["CertificateId"].(string)
	i := strings.LastIndex(native, "-cn-")
	if i < 0 {
		i = strings.LastIndex(native, "-ap-")
	}
	if i <= 0 {
		return nil
	}
	if n, e := strconv.ParseInt(native[:i], 10, 64); e != nil || n < 1 {
		return nil
	}
	target := cn.ResourceRef{Provider: r.Ref.Provider, Account: r.Ref.Account, Kind: "certificate", ID: native[:i], Region: native[i+1:]}
	return []cn.Relation{{From: r.Ref, To: target, Kind: "uses-certificate"}}
}
func numberField(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
