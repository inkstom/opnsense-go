package haproxy

import (
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestHAProxyResolver(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddResolver, c.GetResolver, c.UpdateResolver, c.DeleteResolver,
		&Resolver{Enabled: "1", Name: "ogo-test-resolver", Nameservers: api.SelectedMapList{"192.0.2.53:53"}, ParseResolvConf: "0", ResolveRetries: "3", TimeoutResolve: "1s", TimeoutRetry: "1s"},
		&Resolver{Enabled: "0", Name: "ogo-test-resolver2", Description: "test", Nameservers: api.SelectedMapList{"192.0.2.53:53", "tcp@192.0.2.54:53"}, ParseResolvConf: "1", ResolveRetries: "5",
			TimeoutResolve: "2s", TimeoutRetry: "3s", AcceptedPayloadSize: "8192", HoldValid: "10s", HoldObsolete: "30s", HoldRefused: "31s", HoldNx: "32s", HoldTimeout: "33s", HoldOther: "34s"},
	)
}
