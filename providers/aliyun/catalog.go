package aliyun

import (
	"context"

	cn "github.com/gatework/cloudnet"
)

// Spec describes one enumerable kind. All paths and parameters use the native
// SDK's JSON field names. Dot paths traverse objects; the final list is flattened.
type Spec struct {
	Kind, Product, List, Items, ID, Name, State string
	Global                                      bool
	// ParentKind and ParentParam scope a child list to each observed parent.
	ParentKind, ParentParam string
	RegionParam             string
	// Page is token, number, or single; override native parameter names if needed.
	Page, PageParam, SizeParam, Next, Total string
	Defaults                                map[string]any
	Variants                                []map[string]any
	ParentApplies                           func(cn.Resource) bool
	ParentQuery                             func(cn.Resource) map[string]any
	Fields                                  map[string]string // public field name to SDK response path
	Links                                   []Link
	Actions                                 []Action
	// Project can derive identities, fields and relations from an allowlisted projection.
	Project func(*cn.Resource, *cn.Resource, map[string]any) []cn.Relation
}

// Link maps a native identifier field to a related resource and relation type.
type Link struct {
	Path, Kind, Relation string
	Global               bool
}

// Action describes a supported native mutation and its request and readback contracts.
type Action struct {
	Product                                                      string // optional product for an associated service operation
	Name, Method, TargetParam, RegionParam, TokenParam, ResultID string
	// Mode is create, update, delete or task. Task actions require explicit verification.
	Mode    string
	Inputs  []string // explicitly permitted native request parameters
	Secrets []string // input values must be env: references
	// Match maps mutable request fields to normalized resource fields for readback.
	Match       map[string]string
	Validate    func(cn.ResourceRef, map[string]any) error
	TargetQuery func(cn.ResourceRef) (map[string]any, error)
}

// Caller invokes an Aliyun product method within a selected account and region.
type Caller interface {
	Call(ctx context.Context, product, account, region, method string, params map[string]any) (map[string]any, error)
}
