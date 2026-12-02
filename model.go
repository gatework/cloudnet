package cloudnet

import (
	"encoding/base64"
	"encoding/json"
	"time"
)

// ResourceRef identifies a native resource in its provider namespace. Project
// can hold a GCP project or OCI compartment. An empty region represents a
// global resource. Zone is used only when the native identity is zonally scoped.
type ResourceRef struct {
	Partition string `json:"partition,omitempty"`
	Project   string `json:"project,omitempty"`
	Zone      string `json:"zone,omitempty"`

	Provider string `json:"provider"`
	Account  string `json:"account"`
	Region   string `json:"region,omitempty"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
}

// Key returns an unambiguous encoding of the provider identity for indexing.
func (r ResourceRef) Key() string {
	parts := []string{r.Provider, r.Account, r.Region, r.Kind, r.ID}
	if r.Partition != "" || r.Project != "" || r.Zone != "" {
		parts = append(parts, r.Partition, r.Project, r.Zone)
	}
	b, _ := json.Marshal(parts)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Resource holds the public fields observed for one scoped native resource.
type Resource struct {
	Ref    ResourceRef    `json:"ref"`
	Name   string         `json:"name,omitempty"`
	State  string         `json:"state,omitempty"`
	Fields map[string]any `json:"fields,omitempty"`
}

// Relation links two scoped resource identities with a directional relationship.
type Relation struct {
	Source string      `json:"source,omitempty"`
	From   ResourceRef `json:"from"`
	To     ResourceRef `json:"to"`
	Kind   string      `json:"kind"`
}

// Coverage records the outcome of inventory collection within one resource scope.
type Coverage struct {
	Partition string `json:"partition,omitempty"`
	Project   string `json:"project,omitempty"`
	Zone      string `json:"zone,omitempty"`

	Provider string `json:"provider,omitempty"`
	Account  string `json:"account"`
	Region   string `json:"region,omitempty"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

// Snapshot contains the resources, relationships, and collection coverage of one batch.
type Snapshot struct {
	ID        string     `json:"id"`
	At        time.Time  `json:"at"`
	Resources []Resource `json:"resources"`
	Relations []Relation `json:"relations"`
	Coverage  []Coverage `json:"coverage"`
}

// Expectation attaches a read-only business postcondition to a frozen plan.
// An empty field checks existence. The literal ID "$result" uses the issued ID.
type Expectation struct {
	Target ResourceRef `json:"target"`
	Field  string      `json:"field,omitempty"`
	Equals any         `json:"equals,omitempty"`
	Absent bool        `json:"absent,omitempty"`
}

type coverageScope struct{ Provider, Partition, Account, Project, Region, Zone, Kind string }

func (r ResourceRef) scope() coverageScope {
	return coverageScope{r.Provider, r.Partition, r.Account, r.Project, r.Region, r.Zone, r.Kind}
}
func (c Coverage) resourceScope() ResourceRef {
	return ResourceRef{Provider: coverageProvider(c), Partition: c.Partition, Account: c.Account, Project: c.Project, Region: c.Region, Zone: c.Zone, Kind: c.Kind}
}
