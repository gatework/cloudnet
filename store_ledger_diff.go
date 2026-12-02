package cloudnet

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"
)

// RelationObservation pairs a reported relationship with its observation time and snapshot.
type RelationObservation struct {
	Relation
	SnapshotID string    `json:"snapshot_id"`
	ObservedAt time.Time `json:"observed_at"`
	Historical bool      `json:"historical,omitempty"`
}

// LedgerDetail records one ledger entry and the relationships observed for its resource.
type LedgerDetail struct {
	LedgerRow
	SnapshotID string                `json:"snapshot_id,omitempty"`
	Incoming   []RelationObservation `json:"incoming"`
	Outgoing   []RelationObservation `json:"outgoing"`
}

// LedgerDetail includes references from the selected batch and, if the resource
// was last seen in another batch, its last observed links with their original time.
func (s *Store) LedgerDetail(ctx context.Context, id string, ref ResourceRef) (LedgerDetail, error) {
	v, err := s.LedgerView(ctx, id)
	if err != nil {
		return LedgerDetail{}, err
	}
	i := slices.IndexFunc(v.Rows, func(r LedgerRow) bool { return r.Resource.Ref == ref })
	if i < 0 {
		return LedgerDetail{}, ErrNotFound
	}
	d := LedgerDetail{LedgerRow: v.Rows[i], SnapshotID: v.SnapshotID, Incoming: []RelationObservation{}, Outgoing: []RelationObservation{}}
	seen := map[Relation]bool{}
	for _, batchID := range slices.Compact([]string{v.SnapshotID, d.ObservedSnapshotID}) {
		if batchID == "" {
			continue
		}
		snap, err := s.Snapshot(ctx, batchID)
		if err != nil {
			return LedgerDetail{}, err
		}
		for _, rel := range snap.Relations {
			if seen[rel] || rel.From != ref && rel.To != ref {
				continue
			}
			seen[rel] = true
			o := RelationObservation{Relation: rel, SnapshotID: batchID, ObservedAt: snap.At, Historical: batchID != v.SnapshotID}
			if rel.From == ref {
				d.Outgoing = append(d.Outgoing, o)
			}
			if rel.To == ref {
				d.Incoming = append(d.Incoming, o)
			}
		}
	}
	return d, nil
}

// LedgerChange describes changes to a single resource or its registration between batches.
type LedgerChange struct {
	Ref              ResourceRef `json:"ref"`
	ResourceChange   string      `json:"resource_change,omitempty"`
	AssignmentChange string      `json:"assignment_change,omitempty"`
	Before           *LedgerRow  `json:"before,omitempty"`
	After            *LedgerRow  `json:"after,omitempty"`
}

// LedgerComparison holds the scoped differences between two fixed inventory batches.
type LedgerComparison struct {
	From    string         `json:"from"`
	To      string         `json:"to"`
	Changes []LedgerChange `json:"changes"`
}

// Compare the resource evidence carried by each published ledger view. A batch
// restricted to a different scope does not supersede an intervening observation.
func observationChange(before, after *LedgerRow, oldCoverage string) string {
	if after == nil {
		return ""
	}
	if after.Presence == "missing" {
		if before != nil && before.Presence != "missing" && after.Coverage == "complete" {
			return "missing"
		}
		return ""
	}
	if after.Presence == "unconfirmed" {
		if before != nil && before.Presence != after.Presence {
			return "unconfirmed"
		}
		return ""
	}
	if after.ObservedSnapshotID == "" {
		return ""
	}
	if before == nil || before.ObservedSnapshotID == "" {
		if oldCoverage == "complete" || before != nil && before.Presence == "missing" {
			return "added"
		}
		return "first_observed"
	}
	if !reflect.DeepEqual(before.Resource, after.Resource) {
		return "changed"
	}
	if before.Presence != "observed" {
		return "observed_again"
	}
	return ""
}

// LedgerDiff compares the two published views with registrations effective at
// their observation times. Missing requires a complete target collection.
func (s *Store) LedgerDiff(ctx context.Context, from, to string) (LedgerComparison, error) {
	if from == "" || to == "" {
		return LedgerComparison{}, errors.New("ledger comparison requires two fixed snapshot IDs")
	}
	a, err := s.Snapshot(ctx, from)
	if err != nil {
		return LedgerComparison{}, err
	}
	b, err := s.Snapshot(ctx, to)
	if err != nil {
		return LedgerComparison{}, err
	}
	if from == to {
		return LedgerComparison{From: from, To: to, Changes: []LedgerChange{}}, nil
	}
	reversed := b.At.Before(a.At)
	if b.At.Equal(a.At) {
		if err := s.db.QueryRowContext(ctx, "SELECT a.seq>b.seq FROM snapshots a,snapshots b WHERE a.id=? AND b.id=?", from, to).Scan(&reversed); err != nil {
			return LedgerComparison{}, err
		}
	}
	if reversed {
		return LedgerComparison{}, errors.New("ledger comparison target predates baseline")
	}
	older, err := s.Ledger(ctx, from)
	if err != nil {
		return LedgerComparison{}, err
	}
	newer, err := s.Ledger(ctx, to)
	if err != nil {
		return LedgerComparison{}, err
	}
	result := LedgerComparison{From: from, To: to, Changes: []LedgerChange{}}
	byRef := pairLedgerRows(older, newer)
	ga := indexSnapshot(a)
	for _, x := range byRef {
		x.ResourceChange = observationChange(x.Before, x.After, ga.status(x.Ref))
		var prior, now *Assignment
		if x.Before != nil {
			prior = x.Before.Assignment
		}
		if x.After != nil {
			now = x.After.Assignment
		}
		if !reflect.DeepEqual(prior, now) {
			switch {
			case prior == nil:
				x.AssignmentChange = "registered"
			case now == nil:
				x.AssignmentChange = "unregistered"
			default:
				x.AssignmentChange = "changed"
			}
		}
		if x.ResourceChange != "" || x.AssignmentChange != "" {
			result.Changes = append(result.Changes, x)
		}
	}
	slices.SortFunc(result.Changes, func(a, b LedgerChange) int {
		return cmp.Or(strings.Compare(a.Ref.Key(), b.Ref.Key()), strings.Compare(a.ResourceChange, b.ResourceChange))
	})
	return result, nil
}

func pairLedgerRows(older, newer []LedgerRow) map[ResourceRef]LedgerChange {
	byRef := map[ResourceRef]LedgerChange{}
	for _, r := range older {
		byRef[r.Resource.Ref] = LedgerChange{Ref: r.Resource.Ref, Before: &r}
	}
	for _, r := range newer {
		ref := r.Resource.Ref
		x := byRef[ref]
		x.Ref = ref
		x.After = &r
		byRef[ref] = x
	}
	return byRef
}
