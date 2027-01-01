package udpbroadcastrelay

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
	"github.com/browningluke/opnsense-go/pkg/errs"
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
		t.Skip("os-udpbroadcastrelay plugin not installed")
	}
}

// TestRelay keeps the relay disabled, so no relay process starts. The plugin
// only requires two interfaces once another relay exists, which lets this run
// on a box with WAN as its only assigned interface.
func TestRelay(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	want := &Relay{Enabled: "0", Interfaces: api.SelectedMapList{"wan"}, MulticastAddress: nil,
		ListenPort: "1900", InstanceID: "61", RevertTTL: "0", Description: "tfacc relay"}
	id, err := c.AddRelay(ctx, want)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.DeleteRelay(ctx, id); err != nil {
			t.Errorf("delete: %v", err)
		}
		if _, err := c.GetRelay(ctx, id); !errors.Is(err, errs.ErrNotFound) {
			t.Errorf("get after delete: %v, want not found", err)
		}
	}()

	got, err := c.GetRelay(ctx, id)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get: %+v, %v; want %+v", got, err, want)
	}
	want.MulticastAddress = api.SelectedMapList{"239.255.255.250"}
	want.SourceAddress = "1.1.1.1"
	want.ListenPort = "5353"
	want.RevertTTL = "1"
	want.Description = "tfacc relay 2"
	if err := c.UpdateRelay(ctx, id, want); err != nil {
		t.Fatal(err)
	}
	if got, err = c.GetRelay(ctx, id); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get after update: %+v, %v; want %+v", got, err, want)
	}
	if _, err := c.AddRelay(ctx, &Relay{Enabled: "0", Interfaces: want.Interfaces, ListenPort: "1901", InstanceID: "61"}); err == nil {
		t.Error("add with a duplicate instance ID succeeded")
	}
}
