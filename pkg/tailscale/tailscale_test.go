package tailscale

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
	if strings.Contains(err.Error(), "status code 404") {
		t.Skip("os-tailscale plugin not installed")
	}
	t.Fatal(err)
}

// TestSettings changes every field except enabled (Tailscale stays off, so it
// never contacts a control server), reads them back and restores the original.
func TestSettings(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	if err != nil {
		skipIfAbsent(t, err)
	}
	defer func() {
		if _, err := c.SettingsSet(ctx, &orig.Settings); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := orig.Settings
	want.Enabled = "0"
	want.LoginTimeout = "25"
	want.ListenPort = "41642"
	want.AcceptDNS = "0"
	want.AdvertiseExitNode = "1"
	want.UseExitNode = ""
	want.AcceptSubnetRoutes = "1"
	want.EnableSSH = "1"
	want.DisableSNAT = "1"
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Settings, want) {
		t.Fatalf("read back %+v, want %+v", got.Settings, want)
	}
}

// TestAuthentication sets a fake pre-auth key and a documentation-range login
// server, reads them back (OPNsense returns the key in plain text) and restores.
func TestAuthentication(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.AuthenticationGet(ctx)
	if err != nil {
		skipIfAbsent(t, err)
	}
	defer func() {
		if _, err := c.AuthenticationSet(ctx, &orig.Authentication); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := Authentication{LoginServer: "https://192.0.2.10", PreAuthKey: "tskey-auth-tfacc-fake"}
	if res, err := c.AuthenticationSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.AuthenticationGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Authentication != want {
		t.Fatalf("read back %+v, want %+v", got.Authentication, want)
	}
}

func TestSubnet(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	id, err := c.AddSubnet(ctx, &Subnet{Subnet: "192.0.2.0/24", Description: "tfacc-subnet"})
	if err != nil {
		skipIfAbsent(t, err)
	}
	deleted := false
	defer func() {
		if !deleted {
			if err := c.DeleteSubnet(ctx, id); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	}()

	got, err := c.GetSubnet(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subnet != "192.0.2.0/24" || got.Description != "tfacc-subnet" {
		t.Fatalf("read back %+v", got)
	}

	want := Subnet{Subnet: "198.51.100.0/24"}
	if err := c.UpdateSubnet(ctx, id, &want); err != nil {
		t.Fatal(err)
	}
	if got, err = c.GetSubnet(ctx, id); err != nil || *got != want {
		t.Fatalf("read back %+v, %v, want %+v", got, err, want)
	}

	if err := c.DeleteSubnet(ctx, id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	if _, err := c.GetSubnet(ctx, id); err == nil {
		t.Fatal("subnet still exists after delete")
	}
}
