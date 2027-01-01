package nut

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func testController(t *testing.T) *Controller {
	t.Helper()
	if os.Getenv("OPNSENSE_URI") == "" {
		t.Skip("OPNSENSE_URI not set")
	}
	return &Controller{Api: api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})}
}

func skipIfAbsent(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "status code 404") {
		t.Skip("os-nut plugin not installed")
	}
}

// TestSettings sets a field in every section, reads them back and restores
// the original settings. It does not reconfigure, so NUT stays disabled.
func TestSettings(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.SettingsSet(ctx, &orig.Nut); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := orig.Nut
	want.General.Mode = "netclient"
	want.General.Name = "tfacc-ups"
	want.General.Listen = api.SelectedMapList{"127.0.0.1"}
	want.Account.AdminPassword = "tfacc-admin"
	want.Account.MonPassword = "tfacc-mon"
	want.Usbhid.Args = api.SelectedMapList{"port=auto", "vendorid=0764"}
	want.Snmp.Args = api.SelectedMapList{"community=tfacc", "port=192.0.2.20"}
	want.Riello.Args = nil
	want.Apcupsd.Hostname = "ups.example.com"
	want.Apcupsd.Port = "3551"
	want.Netclient.Address = "192.0.2.30"
	want.Netclient.Port = "3494"
	want.Netclient.User = "tfacc"
	want.Netclient.Password = "tfacc-net"
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Nut, want) {
		t.Fatalf("read back %+v, want %+v", got.Nut, want)
	}
}
