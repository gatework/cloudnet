package cloudnet_test

import (
	"strings"
	"testing"

	"github.com/gatework/cloudnet"
)

func FuzzEndpointHostname(f *testing.F) {
	for _, value := range []string{" API.Example.test. ", "127.0.0.1", "[]", "-edge.example", "*.cdn.example", "a..b"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		host, err := cloudnet.EndpointHostname(value)
		if err != nil {
			return
		}
		canonical, err := cloudnet.EndpointHostname(host)
		if err != nil || canonical != host || strings.ToLower(host) != host {
			t.Fatalf("hostname %q normalized to %q then %q (%v)", value, host, canonical, err)
		}
	})
}
