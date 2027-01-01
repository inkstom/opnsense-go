package crowdsec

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
		t.Skip("os-crowdsec plugin not installed")
	}
}

// TestGeneral sets every field, reads them back and restores the original
// settings. It does not reconfigure, so the service state is left alone.
func TestGeneral(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.GeneralGet(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.GeneralSet(ctx, &orig.General); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := orig.General
	// The agent, LAPI and bouncer stay off: enabling them registers with the
	// CrowdSec central API and loads pf blocklists.
	want.LapiManualConfiguration = "1"
	want.LapiListenAddress = "192.0.2.10"
	want.LapiListenPort = "18080"
	want.RulesLog = "1"
	want.RulesTag = "tfacc"
	want.EnrollKey = "tfacc0123456789"
	want.FirewallVerbose = "1"
	if res, err := c.GeneralSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.GeneralGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.General, want) {
		t.Fatalf("read back %+v, want %+v", got.General, want)
	}
}
