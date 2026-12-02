package app

import (
	"testing"

	cn "github.com/gatework/cloudnet"
)

// Two accounts can own the same native ID. A failed credential refresh on one
// must retain its previous evidence while publishing the other account's update.
func TestPartialSyncPreservesBothAccountInventories(t *testing.T) {
	admin := newAdministratorCLI(t)
	var batch struct {
		ID string `json:"id"`
	}
	admin.run(t, 0, &batch, "sync", "--kind", "vpc")
	if batch.ID == "" {
		t.Fatal("missing initial snapshot")
	}
	delete(admin.accounts, firstOwner)
	admin.accounts[secondOwner].visible = "current"
	var rows []cn.LedgerRow
	admin.run(t, 1, &rows, "ledger", "list", "--live", "--kind", "vpc")
	if len(rows) != 2 {
		t.Fatalf("lost account evidence: %+v", rows)
	}
	for _, r := range rows {
		switch r.Resource.Ref.Account {
		case firstOwner:
			if r.Resource.Name != "original" || r.Presence != "unconfirmed" || r.ObservedSnapshotID != batch.ID {
				t.Fatalf("failed scope: %+v", r)
			}
		case secondOwner:
			if r.Resource.Name != "current" || r.Presence != "observed" || r.ObservedSnapshotID == batch.ID {
				t.Fatalf("healthy scope: %+v", r)
			}
		default:
			t.Fatalf("unexpected owner: %+v", r)
		}
	}
}
