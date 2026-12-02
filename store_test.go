package cloudnet

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "cloudnet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestScopeLedger(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	a := ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "vpc", ID: "id"}
	b := a
	b.Account = "b"
	at := time.Now().Add(-time.Hour).UTC()
	old := Snapshot{ID: "one", At: at, Resources: []Resource{{Ref: a, Name: "first"}, {Ref: b}}}
	if _, err := s.SaveSnapshot(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSnapshot(ctx, old); err != nil {
		t.Fatal(err)
	}
	old.Resources[0].Name = "different"
	if _, err := s.SaveSnapshot(ctx, old); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	snap := Snapshot{ID: "two", At: at.Add(time.Minute), Coverage: []Coverage{{Account: "a", Region: "r", Kind: "vpc", Status: "denied"}, {Account: "b", Region: "r", Kind: "vpc", Status: "complete"}}}
	if _, err := s.SaveSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	assignment := Assignment{Ref: a, Team: "network", Services: []string{"core", "sales", "core"}}
	if err := s.Assign(ctx, assignment); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Ledger(ctx, "")
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, r := range rows {
		switch r.Resource.Ref {
		case a:
			if r.Presence != "unconfirmed" || r.Assignment == nil || len(r.Assignment.Services) != 2 {
				t.Fatal(r)
			}
		case b:
			if r.Presence != "missing" {
				t.Fatal(r)
			}
		}
	}
	rows, err = s.Ledger(ctx, "one")
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, r := range rows {
		if r.Presence != "observed" || r.Assignment != nil {
			t.Fatal(r)
		}
	}
	bad := assignment
	bad.Ref.ID = ""
	if err := s.ImportAssignments(ctx, []Assignment{{Ref: a, Team: "wrong"}, bad}); err == nil {
		t.Fatal("invalid import succeeded")
	}
	versions, err := s.AssignmentHistory(ctx, a)
	if err != nil || len(versions) != 1 || versions[0].Assignment.Team != "network" {
		t.Fatal(versions, err)
	}
	if _, err = s.SaveSnapshot(ctx, Snapshot{ID: "bad", Resources: []Resource{{Ref: a}, {Ref: ResourceRef{}}}}); err == nil {
		t.Fatal("bad snapshot published")
	}
	if _, err = s.Snapshot(ctx, "bad"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestStableImportAndProviderIsolatedCoverage(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	vpc := ResourceRef{Provider: "aliyun", Account: "shared", Region: "r", Kind: "vpc", ID: "v"}
	other := vpc
	other.Provider = "aws"
	now := time.Now().UTC()
	snap := Snapshot{At: now, Resources: []Resource{{Ref: vpc}, {Ref: other}, {Ref: vpc}}, Coverage: []Coverage{{Account: "shared", Region: "r", Kind: "vpc", Status: "complete"}}}
	id, err := s.SaveSnapshot(ctx, snap)
	if err != nil {
		t.Fatal(err)
	}
	snap.Resources = []Resource{{Ref: other}, {Ref: vpc}}
	snap.Coverage[0].Provider = "aliyun"
	id2, err := s.SaveSnapshot(ctx, snap)
	if err != nil || id2 != id {
		t.Fatal(id, id2, err)
	}
	if _, err = s.SaveSnapshot(ctx, Snapshot{At: now.Add(time.Second), Coverage: snap.Coverage}); err != nil {
		t.Fatal(err)
	}
	list, err := s.Ledger(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Resource.Ref == vpc && r.Presence != "missing" {
			t.Fatal(r)
		}
		if r.Resource.Ref == other && r.Presence != "observed" {
			t.Fatal(r)
		}
	}
}

func TestLegacyCoverageMigratesIntoAliyunScope(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "vpc", ID: "n"}
	snap := Snapshot{ID: "old", At: now, Resources: []Resource{{Ref: r}}, Coverage: []Coverage{{Account: "a", Region: "r", Kind: "vpc", Status: "complete"}}}
	if _, err = s.SaveSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	_, err = s.db.ExecContext(t.Context(), `ALTER TABLE coverage RENAME TO qualified_coverage;
CREATE TABLE coverage(account TEXT,region TEXT,kind TEXT,snapshot_seq INTEGER,status TEXT,PRIMARY KEY(account,region,kind,snapshot_seq));
INSERT INTO coverage SELECT account,region,kind,snapshot_seq,status FROM qualified_coverage;
DROP TABLE qualified_coverage;
PRAGMA user_version=1;`)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.Ledger(t.Context(), "old")
	if err != nil || len(rows) != 1 || rows[0].Coverage != "complete" {
		t.Fatal(rows, err)
	}
}
func TestBackfillCannotRewriteAnEarlierPublication(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	r := ResourceRef{Provider: "aliyun", Account: "a", Region: "r", Kind: "vpc", ID: "backfilled"}
	if _, err := s.SaveSnapshot(t.Context(), Snapshot{ID: "published", At: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSnapshot(t.Context(), Snapshot{ID: "backfill", At: now.Add(-time.Minute), Resources: []Resource{{Ref: r}}}); err != nil {
		t.Fatal(err)
	}
	fixed, err := s.Ledger(t.Context(), "published")
	if err != nil || len(fixed) != 0 {
		t.Fatal(fixed, err)
	}
	current, err := s.Ledger(t.Context(), "")
	if err != nil || len(current) != 1 {
		t.Fatal(current, err)
	}
}

func TestAssignmentPatchPreviewRollbackAndConcurrentMerge(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	ref := fixtureRef("alb", "lb")
	initial := Assignment{Ref: ref, Team: "network", Notes: "keep", UseStatus: "active", Services: []string{"web", "api"}}
	if err := s.Assign(ctx, initial); err != nil {
		t.Fatal(err)
	}
	p := AssignmentPatch{Ref: ref, Fields: map[string]any{"team": nil, "use_status": "retired"}}
	rows, err := s.PatchAssignments(ctx, []AssignmentPatch{p}, false)
	if err != nil || len(rows) != 1 || rows[0].Team != "" || rows[0].Notes != "keep" || rows[0].UseStatus != "retired" {
		t.Fatal(rows, err)
	}
	h, err := s.AssignmentHistory(ctx, ref)
	if err != nil || len(h) != 1 {
		t.Fatal(h, err)
	}
	for _, bad := range []AssignmentPatch{{Ref: ref, Fields: map[string]any{"unexpected": "value"}}, {Ref: ref, Fields: map[string]any{"services": "incorrect"}}} {
		if _, err = s.PatchAssignments(ctx, []AssignmentPatch{bad}, true); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, err = s.PatchAssignments(ctx, []AssignmentPatch{p, p}, true); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for _, fields := range []map[string]any{{"purpose": "publish"}, {"cost_center": "ops"}} {
		go func() {
			_, err := s.PatchAssignments(ctx, []AssignmentPatch{{Ref: ref, Fields: fields}}, true)
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	rows, err = s.PatchAssignments(ctx, []AssignmentPatch{p}, true)
	if err != nil || rows[0].Team != "" || rows[0].CostCenter != "ops" || rows[0].Purpose != "publish" || rows[0].Notes != "keep" || len(rows[0].Services) != 2 {
		t.Fatal(rows, err)
	}
}

func TestCloudNamespacesPreserveIdentityAndCoverage(t *testing.T) {
	s := testStore(t)
	base := ResourceRef{Provider: "aws", Partition: "aws", Account: "shared", Region: "us-east-1", Kind: "gateway", ID: "id"}
	gov := base
	gov.Partition = "aws-us-gov"
	gcp := ResourceRef{Provider: "gcp", Project: "proj", Kind: "network", ID: "shared"}
	gsub := gcp
	gsub.Region = "us-east1"
	gsub.Kind = "subnet"
	gzone := gsub
	gzone.Zone = "us-east1-b"
	oci := ResourceRef{Provider: "oci", Account: "tenancy", Project: "compartment-a", Region: "region", Kind: "gateway", ID: "id"}
	peer := oci
	peer.Project = "compartment-b"
	items := []ResourceRef{base, gov, gcp, gsub, gzone, oci, peer}
	var resources []Resource
	keys := map[string]bool{}
	for _, r := range items {
		if keys[r.Key()] {
			t.Fatal("identity collision", r)
		}
		keys[r.Key()] = true
		resources = append(resources, Resource{Ref: r})
	}
	now := time.Now().UTC()
	if _, err := s.SaveSnapshot(t.Context(), Snapshot{At: now, Resources: resources}); err != nil {
		t.Fatal(err)
	}
	covs := []Coverage{}
	for _, r := range []ResourceRef{base, gsub, oci} {
		covs = append(covs, Coverage{Provider: r.Provider, Partition: r.Partition, Account: r.Account, Project: r.Project, Region: r.Region, Zone: r.Zone, Kind: r.Kind, Status: "complete"})
	}
	if _, err := s.SaveSnapshot(t.Context(), Snapshot{At: now.Add(time.Second), Coverage: covs}); err != nil {
		t.Fatal(err)
	}
	list, err := s.Ledger(t.Context(), "")
	if err != nil || len(list) != len(items) {
		t.Fatal(list, err)
	}
	for _, r := range list {
		want := "observed"
		if r.Resource.Ref == base || r.Resource.Ref == gsub || r.Resource.Ref == oci {
			want = "missing"
		}
		if r.Presence != want {
			t.Fatal(r, want)
		}
	}
	old := ResourceRef{Provider: "aliyun", Account: "acct", Region: "r", Kind: "vpc", ID: "id"}
	if old.Key() != "WyJhbGl5dW4iLCJhY2N0IiwiciIsInZwYyIsImlkIl0" {
		t.Fatalf("legacy identity changed: %s", old.Key())
	}
}

func TestTagAttributionKeepsRegisterAndExplainsDisagreements(t *testing.T) {
	s := testStore(t)
	ref := fixtureRef("alb", "ingress")
	raw := Resource{Ref: ref, Fields: map[string]any{"tags": map[string]any{"owner": "cloud-team", "env": "prod", "environment": "test", "application": "payments"}}}
	_, err := s.SaveSnapshot(t.Context(), Snapshot{At: time.Now(), Resources: []Resource{raw}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Assign(t.Context(), Assignment{Ref: ref, Team: "platform", Services: []string{"payments", "sales"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Reconcile(t.Context(), "")
	if err != nil || len(rows) != 1 || rows[0].Assignment.Team != "platform" {
		t.Fatal(rows, err)
	}
	status := map[string]string{}
	for _, x := range rows[0].Attribution {
		status[x.Tag] = x.Status
	}
	if status["owner"] != "conflict" || status["env"] != "ambiguous" || status["environment"] != "ambiguous" || status["application"] != "consistent" {
		t.Fatal(status)
	}
	h, err := s.AssignmentHistory(t.Context(), ref)
	if err != nil || len(h) != 1 {
		t.Fatal(h, err)
	}
}

func TestLedgerDetailAndDiffRetainScopeAndOwnershipHistory(t *testing.T) {
	ctx := t.Context()
	s := testStore(t)
	scope := fixtureRef("vpc", "v")
	peer := fixtureRef("vswitch", "s")
	if err := s.Assign(ctx, Assignment{Ref: scope, Team: "team-a"}); err != nil {
		t.Fatal(err)
	}
	first := Snapshot{ID: "before", At: time.Now().UTC(), Resources: []Resource{{Ref: scope, Name: "before"}, {Ref: peer}}, Relations: []Relation{{From: peer, To: scope, Kind: "member-of"}}, Coverage: []Coverage{{Account: "a", Region: "r", Kind: "vpc", Status: "complete"}, {Account: "a", Region: "r", Kind: "vswitch", Status: "complete"}}}
	if _, err := s.SaveSnapshot(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PatchAssignments(ctx, []AssignmentPatch{{Ref: scope, Fields: map[string]any{"team": "team-b"}}}, true); err != nil {
		t.Fatal(err)
	}
	next := Snapshot{ID: "newer", At: time.Now().UTC(), Resources: []Resource{{Ref: scope, Name: "after"}}, Coverage: []Coverage{{Account: "a", Region: "r", Kind: "vpc", Status: "complete"}, {Account: "a", Region: "r", Kind: "vswitch", Status: "denied"}}}
	if _, err := s.SaveSnapshot(ctx, next); err != nil {
		t.Fatal(err)
	}
	d, err := s.LedgerDetail(ctx, "newer", peer)
	if err != nil || d.Presence != "unconfirmed" || len(d.Outgoing) != 1 || !d.Outgoing[0].Historical || d.ObservedSnapshotID != "before" || !d.FirstObservedAt.Equal(first.At) {
		t.Fatal(d, err)
	}
	d, err = s.LedgerDetail(ctx, "before", scope)
	if err != nil || len(d.Incoming) != 1 || d.Incoming[0].Historical {
		t.Fatal(d, err)
	}
	diff, err := s.LedgerDiff(ctx, "before", "newer")
	if err != nil || len(diff.Changes) != 2 {
		t.Fatal(diff, err)
	}
	for _, c := range diff.Changes {
		if c.Ref == peer && c.ResourceChange != "unconfirmed" {
			t.Fatal(c)
		}
		if c.Ref == scope && (c.ResourceChange != "changed" || c.AssignmentChange != "changed" || c.Before.Assignment.Team != "team-a" || c.After.Assignment.Team != "team-b") {
			t.Fatal(c)
		}
	}
	next.ID = "complete"
	next.At = time.Now().UTC()
	next.Coverage[1].Status = "complete"
	if _, err = s.SaveSnapshot(ctx, next); err != nil {
		t.Fatal(err)
	}
	diff, err = s.LedgerDiff(ctx, "before", "complete")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range diff.Changes {
		if c.Ref == peer && c.ResourceChange != "missing" {
			t.Fatal(c)
		}
	}
}

func TestLedgerDiffUsesIntermediateCoverageAndFixedRegistrations(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	vpc := fixtureRef("vpc", "v")
	subnet := fixtureRef("vswitch", "s")
	for i, data := range []struct {
		id     string
		rows   []Resource
		scopes []Coverage
	}{
		{"A", []Resource{{Ref: vpc, Name: "before"}, {Ref: subnet}}, nil},
		{"B", []Resource{{Ref: vpc, Name: "after"}}, []Coverage{{Account: "a", Region: "r", Kind: "vswitch", Status: "denied"}}},
		{"C", nil, []Coverage{{Account: "a", Region: "r", Kind: "eip", Status: "complete"}}},
	} {
		if _, err := s.SaveSnapshot(ctx, Snapshot{ID: data.id, At: now.Add(time.Duration(i+1) * time.Hour), Resources: data.rows, Coverage: data.scopes}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Assign(ctx, Assignment{Ref: vpc, Team: "new"}); err != nil {
		t.Fatal(err)
	}
	d, err := s.LedgerDetail(ctx, "C", vpc)
	if err != nil || d.Assignment != nil || d.ObservedSnapshotID != "B" {
		t.Fatal(d, err)
	}
	h, err := s.AssignmentHistoryAt(ctx, vpc, "C")
	if err != nil || len(h) != 0 {
		t.Fatal(h, err)
	}
	diff, err := s.LedgerDiff(ctx, "A", "C")
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]string{}
	for _, r := range diff.Changes {
		state[r.Ref.Kind] = r.ResourceChange
	}
	if state["vpc"] != "changed" || state["vswitch"] != "unconfirmed" {
		t.Fatal(diff)
	}
	diff, err = s.LedgerDiff(ctx, "B", "C")
	if err != nil || len(diff.Changes) != 0 {
		t.Fatal(diff, err)
	}
}
