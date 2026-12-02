package cloudnet

import "context"

// Capability describes a provider's supported inventory and mutations. A
// read-only kind has no actions. Native methods retain their product semantics.
type Capability struct {
	Kind       string       `json:"kind"`
	Product    string       `json:"product"`
	List       string       `json:"list"`
	Parent     string       `json:"parent,omitempty"`
	Global     bool         `json:"global"`
	ReadAccess APIAccess    `json:"read_access"`
	Actions    []ActionInfo `json:"actions"`
}

// CapabilityEvidence identifies the tests and cloud verification supporting an action.
type CapabilityEvidence struct {
	ContractTest string `json:"sdk_contract_test"`
	ReplayTest   string `json:"focused_replay_test,omitempty"`
	Live         string `json:"live_account_verification"`
}

// ActionInfo describes a native write, its inputs, and its readback contract.
type ActionInfo struct {
	Evidence CapabilityEvidence `json:"validation"`

	Name               string            `json:"name"`
	Method             string            `json:"method"`
	Mode               string            `json:"mode"`
	Inputs             []string          `json:"inputs,omitempty"`
	Secrets            []string          `json:"secret_references,omitempty"`
	VerifyFields       map[string]string `json:"readback_fields,omitempty"`
	Access             APIAccess         `json:"access"`
	AdditionalReadback []APIAccess       `json:"additional_readback,omitempty"`
	TokenParameter     string            `json:"token_parameter,omitempty"`
	ResultIdentifier   string            `json:"result_identifier,omitempty"`
}

// APIAccess records one native API and its published permissions and required inputs.
type APIAccess struct {
	RequiredParameters  []string `json:"required_parameters,omitempty"`
	Product             string   `json:"product"`
	Method              string   `json:"method"`
	SDKModule           string   `json:"sdk_module"`
	SDKVersion          string   `json:"sdk_version"`
	Documentation       string   `json:"documentation"`
	AuthorizationSystem string   `json:"authorization_system"`
	Permissions         []string `json:"permissions"`
}

// Discovery is the inventory interface used by a multi-provider consumer.
// A provider may also expose its own configuration-specific selection options.
type Discovery interface {
	Discover(ctx context.Context, owner string, regions, kinds []string) (Snapshot, error)
}

// CapabilityCatalog lists the resource and action contracts supported by a provider.
type CapabilityCatalog interface {
	Capabilities() []Capability
}
