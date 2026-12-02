package cloudnet

import (
	"context"
)

// FieldChange pairs a requested field with its observed prior value when available.
type FieldChange struct {
	Parameter    string `json:"parameter"`
	KnownCurrent bool   `json:"known_current"`
	Current      any    `json:"current,omitempty"`
	Desired      any    `json:"desired"`
}

// ReadAPI identifies a scoped native read supporting preflight.
type ReadAPI struct {
	Product       string   `json:"product"`
	Account       string   `json:"account"`
	Region        string   `json:"region,omitempty"`
	Method        string   `json:"method"`
	RAMActions    []string `json:"ram_actions,omitempty"`
	Documentation string   `json:"documentation,omitempty"`
}

// ChangeReview records the differences, dependencies, and risks observed during planning.
type ChangeReview struct {
	NativeReadback   string `json:"native_readback"`
	TokenParameter   string `json:"token_parameter,omitempty"`
	ResultIdentifier string `json:"result_identifier,omitempty"`
	Recovery         string `json:"recovery"`

	ReadAPIs []ReadAPI `json:"preflight_reads,omitempty"`

	Principal           string        `json:"cloud_principal,omitempty"`
	Product             string        `json:"product"`
	Method              string        `json:"method"`
	Mode                string        `json:"mode"`
	Differences         []FieldChange `json:"differences,omitempty"`
	SnapshotID          string        `json:"impact_snapshot,omitempty"`
	Coverage            []Coverage    `json:"impact_coverage,omitempty"`
	Impact              []ImpactItem  `json:"impact,omitempty"`
	Users               []Assignment  `json:"business_users,omitempty"`
	GuardEvidence       any           `json:"guard_evidence,omitempty"`
	PotentiallyBillable bool          `json:"may_incur_charges"`
	Irreversible        bool          `json:"irreversible"`
}
type changeReviewer interface {
	Review(ctx context.Context, change Change) (string, ChangeReview, error)
}

func (s *Store) enrichReview(ctx context.Context, target ResourceRef, review *ChangeReview) error {
	view, e := s.LedgerView(ctx, "")
	if e != nil {
		return e
	}
	if view.SnapshotID == "" {
		return nil
	}
	snap, e := s.Snapshot(ctx, view.SnapshotID)
	if e != nil {
		return e
	}
	review.SnapshotID = snap.ID
	review.Coverage = snap.Coverage
	review.Impact = Impact(snap, target)
	refs := map[ResourceRef]bool{target: true}
	for _, x := range review.Impact {
		refs[x.Ref] = true
	}
	for _, r := range view.Rows {
		if refs[r.Resource.Ref] && r.Assignment != nil {
			review.Users = append(review.Users, *r.Assignment)
		}
	}
	return nil
}
