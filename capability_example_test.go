package cloudnet

import (
	"context"
	"fmt"
)

// inventoryFixture represents two platform callbacks that a consumer can use
// to select a product and inspect its inventory without cloud credentials.
type inventoryFixture struct{}

func (inventoryFixture) Capabilities() []Capability {
	return []Capability{{Kind: "vpc", Product: "VPC"}}
}

func (inventoryFixture) Discover(_ context.Context, owner string, regions, kinds []string) (Snapshot, error) {
	var snapshot Snapshot
	for _, region := range regions {
		for _, kind := range kinds {
			snapshot.Coverage = append(snapshot.Coverage, Coverage{Account: owner, Region: region, Kind: kind, Status: "complete"})
		}
	}
	return snapshot, nil
}

func ExampleDiscovery() {
	var catalog CapabilityCatalog = inventoryFixture{}
	var provider Discovery = inventoryFixture{}
	// Inventory scope comes from the provider's published capability list.
	var kinds []string
	for _, item := range catalog.Capabilities() {
		if item.Product == "VPC" {
			kinds = append(kinds, item.Kind)
		}
	}
	snapshot, err := provider.Discover(context.Background(), "network-team", []string{"cn-hangzhou"}, kinds)
	if err != nil {
		panic(err)
	}
	for _, scope := range snapshot.Coverage {
		fmt.Println(scope.Account, scope.Region, scope.Kind, scope.Status)
	}
	// Output: network-team cn-hangzhou vpc complete
}
