package netbird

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
		t.Skip("os-netbird plugin not installed")
	}
	t.Fatal(err)
}

// TestSettings changes a field in every section with NetBird kept off, reads
// them back and restores the original.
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
	want.General = SettingsGeneral{Enable: "0", WireguardPort: "51821", IPMapping: "192.0.2.1/10.0.0.1"}
	want.Firewall.BlockInboundConnection = "1"
	want.SSH.EnableSFTP = "1"
	want.DNS.Enable = "0"
	want.Routing.AccessLan = "0"
	want.PostQuantum.EnableRosenpass = "1"
	want.Syslog.LogLevel = "debug"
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

// TestAuthentication changes only the management URL: the setup key is
// update-only and can't be cleared again, so the test never sets one.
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

	want := Authentication{ManagementURL: "https://192.0.2.20"}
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
