package zerotier

import (
	"context"
	"os"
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

// TestSettings sets the token and local.conf with ZeroTier kept off (a set
// starts ZeroTier when enabled, which contacts the ZeroTier roots), reads them
// back and restores the original.
func TestSettings(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "status code 404") {
			t.Skip("os-zerotier plugin not installed")
		}
		t.Fatal(err)
	}
	if orig.Zerotier.Enabled == "1" {
		t.Skip("ZeroTier is enabled on the target; not touching it")
	}
	defer func() {
		if _, err := c.SettingsSet(ctx, &orig.Zerotier); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := Settings{Enabled: "0", ApiAccessToken: "tfacc-fake-token", LocalConf: `{"settings":{"primaryPort":19993}}`}
	// The result is the output of the start or stop command, not "saved".
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result == "failed" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Zerotier != want {
		t.Fatalf("read back %+v, want %+v", got.Zerotier, want)
	}
}
