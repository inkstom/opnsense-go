package wol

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
		t.Skip("os-wol plugin not installed")
	}
}

func TestHost(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	want := &Host{Interface: "wan", Mac: "02:00:5e:10:00:01", Description: "tfacc host"}
	id, err := c.AddHost(ctx, want)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.DeleteHost(ctx, id); err != nil {
			t.Errorf("delete: %v", err)
		}
		if _, err := c.GetHost(ctx, id); !errors.Is(err, errs.ErrNotFound) {
			t.Errorf("get after delete: %v, want not found", err)
		}
	}()

	got, err := c.GetHost(ctx, id)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get: %+v, %v; want %+v", got, err, want)
	}
	want = &Host{Interface: "wan", Mac: "02:00:5e:10:00:02"}
	if err := c.UpdateHost(ctx, id, want); err != nil {
		t.Fatal(err)
	}
	if got, err = c.GetHost(ctx, id); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get after update: %+v, %v; want %+v", got, err, want)
	}
}
