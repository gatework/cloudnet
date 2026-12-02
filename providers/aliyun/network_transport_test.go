package aliyun

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	cn "github.com/gatework/cloudnet"
)

// The mutation succeeds immediately but the control plane still returns the
// old next hop. Reopening SQLite simulates resuming in a new CLI invocation.
func TestSignedRouteChangeRecovery(t *testing.T) {
	const account, region = "route-test-owner", "cn-hangzhou"
	const table, entry, previous, desired = "vtb-test", "rte-test", "eni-old", "eni-new"
	var writes, staleReads, convergedReads atomic.Int32
	var visible atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("x-acs-action")
		query := r.URL.Query()
		auth := r.Header.Get("Authorization")
		_, signature, ok := strings.Cut(auth, ",Signature=")
		digest, decodeErr := hex.DecodeString(signature)
		if !ok || decodeErr != nil || len(digest) != 32 || !strings.Contains(auth, "Credential=route-local-key") ||
			r.Header.Get("x-acs-version") != "2016-04-28" || query.Get("RegionId") != region {
			t.Errorf("invalid signed %s request (version %q, region %q)", action, r.Header.Get("x-acs-version"), query.Get("RegionId"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch action {
		case "DescribeRouteTableList":
			fmt.Fprintf(w, `{"RequestId":"table-read","TotalCount":1,"PageNumber":1,"PageSize":50,"RouterTableList":{"RouterTableListType":[{"RouteTableId":%q,"VpcId":"vpc-test","RouteTableType":"Custom","Status":"Available"}]}}`, table)
		case "DescribeRouteEntryList":
			if query.Get("RouteTableId") != table {
				t.Errorf("route lookup used table %q", query.Get("RouteTableId"))
			}
			nextHop := previous
			if visible.Load() {
				nextHop = desired
				convergedReads.Add(1)
			} else if writes.Load() > 0 {
				staleReads.Add(1)
			}
			fmt.Fprintf(w, `{"RequestId":"route-read","RouteEntrys":{"RouteEntry":[{"RouteTableId":%q,"RouteEntryId":%q,"DestinationCidrBlock":"10.30.0.0/16","Status":"Available","Type":"Custom","NextHops":{"NextHop":[{"NextHopId":%q,"NextHopType":"NetworkInterface","Enabled":1}]}}]}}`, table, entry, nextHop)
		case "ModifyRouteEntry":
			if n := writes.Add(1); n != 1 {
				t.Errorf("received duplicate native write %d", n)
			}
			if r.Method != http.MethodPost {
				t.Errorf("write method = %s", r.Method)
			}
			for field, want := range map[string]string{"RouteEntryId": entry, "RouteTableId": table, "NewNextHopId": desired, "NewNextHopType": "NetworkInterface"} {
				if got := query.Get(field); got != want {
					t.Errorf("%s=%q, want %q", field, got, want)
				}
			}
			io.WriteString(w, `{"RequestId":"route-write-1"}`)
		default:
			t.Errorf("unexpected API action %q", action)
			http.Error(w, "unexpected action", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("CLOUDNET_ROUTE_TEST_KEY", "route-local-key")
	t.Setenv("CLOUDNET_ROUTE_TEST_SECRET", "route-local-secret")
	sdk, err := NewSDK(Profile{Account: account, Regions: []string{region}, AccessKeyEnv: "CLOUDNET_ROUTE_TEST_KEY", SecretKeyEnv: "CLOUDNET_ROUTE_TEST_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	local := sdk.config(region).SetProtocol("HTTP").SetEndpoint(strings.TrimPrefix(server.URL, "http://"))
	client, err := newClient("vpc", local)
	if err != nil {
		t.Fatal(err)
	}
	sdk.verified = true
	sdk.clients[[2]string{"vpc", region}] = client
	provider := New(sdk)

	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "workspace.db")
	db, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	change := cn.Change{Target: cn.ResourceRef{Provider: "aliyun", Account: account, Region: region, Kind: "route-entry", ID: entry},
		Action: "change-next-hop", Parameters: map[string]any{"RouteTableId": table, "NewNextHopId": desired, "NewNextHopType": "NetworkInterface"}}
	plan, err := db.Plan(ctx, change, provider)
	if err != nil || plan.Change.BeforeDigest == "" || plan.Digest == "" || writes.Load() != 0 {
		db.Close()
		t.Fatalf("plan=%+v writes=%d err=%v", plan, writes.Load(), err)
	}
	pending, err := db.Apply(ctx, plan.ID, plan.Digest, provider)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, cn.ErrUnverified) || pending.Status != "unverified" || pending.RequestID != "route-write-1" || pending.SubmittedAt.IsZero() || pending.PlanID != plan.ID || writes.Load() != 1 || staleReads.Load() == 0 {
		t.Fatalf("pending=%+v writes=%d stale readbacks=%d err=%v", pending, writes.Load(), staleReads.Load(), err)
	}

	reopened, err := cn.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	retry, err := reopened.Apply(ctx, plan.ID, plan.Digest, provider)
	if !errors.Is(err, cn.ErrUnverified) || retry.ID != pending.ID || writes.Load() != 1 {
		t.Fatalf("replay=%+v writes=%d err=%v", retry, writes.Load(), err)
	}
	visible.Store(true)
	verified, err := reopened.Resume(ctx, pending.ID, provider)
	if err != nil || verified.Status != "verified" || verified.ID != pending.ID || verified.RequestID != pending.RequestID || writes.Load() != 1 || convergedReads.Load() == 0 {
		t.Fatalf("verified=%+v writes=%d converged readbacks=%d err=%v", verified, writes.Load(), convergedReads.Load(), err)
	}
	stored, err := reopened.GetReceipt(ctx, pending.ID)
	if err != nil || stored.Status != "verified" || stored.PlanID != plan.ID || stored.RequestID != verified.RequestID {
		t.Fatalf("persisted receipt=%+v err=%v", stored, err)
	}

}
