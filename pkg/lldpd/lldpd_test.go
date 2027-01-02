package lldpd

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
		t.Skip("os-lldpd plugin not installed")
	}
}

// roundTrip sets want, checks it reads back unchanged and restores the
// original settings. It does not reconfigure, so the service never starts.
func roundTrip[W any, S any](t *testing.T, get func(context.Context) (*W, error), set func(context.Context, *S) (*api.ActionResult, error), inner func(*W) *S, change func(*S)) {
	t.Helper()
	ctx := context.Background()
	orig, err := get(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := set(ctx, inner(orig)); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()
	want := *inner(orig)
	change(&want)
	if res, err := set(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*inner(got), want) {
		t.Fatalf("read back %+v, want %+v", *inner(got), want)
	}
}

func TestGeneral(t *testing.T) {
	c := testController(t)
	roundTrip(t, c.GeneralGet, c.GeneralSet, func(w *GeneralWrapper) *General { return &w.General }, func(g *General) {
		*g = General{Enabled: "0", Cdp: "1", Fdp: "1", Edp: "1", Sonmp: "1", AgentX: "1", Interface: "vtnet1"}
	})
}
