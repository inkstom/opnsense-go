package haproxy

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// TestHAProxySettings sets a field in every section, reads them back and
// restores the original settings. It does not reconfigure, and never enables
// HAProxy.
func TestHAProxySettings(t *testing.T) {
	c := crudController()
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "status code 404") {
			t.Skip("os-haproxy plugin not installed")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := c.SettingsSet(ctx, &orig.Haproxy); err != nil {
			t.Errorf("restore: %v", err)
		}
	})

	want := orig.Haproxy
	want.General.Enabled = "0"
	want.General.HardStopAfter = "90s"
	want.General.Peers.Port1 = "1025"
	want.General.Tuning.BufferSize = "32768"
	want.General.Tuning.SSLBindOptions = api.SelectedMapList{"no-tls-tickets", "prefer-client-ciphers"}
	want.General.Defaults.TimeoutClient = "45s"
	want.General.Defaults.Redispatch = "x1"
	// Sent in this order, not sorted; OPNsense stores and renders it as sent.
	want.General.Defaults.InitAddr = api.SelectedMapListOrdered{"libc", "last"}
	want.General.Logging.Level = "notice"
	want.General.Stats.PrometheusBind = api.SelectedMapList{"127.0.0.1:18404"}
	want.General.Cache.MaxAge = "120"
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The get reads init_addr back in option order, whatever order was saved.
	want.General.Defaults.InitAddr = api.SelectedMapListOrdered{"last", "libc"}
	if !reflect.DeepEqual(got.Haproxy, want) {
		t.Fatalf("read back %+v, want %+v", got.Haproxy, want)
	}
}
