package netsnmp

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
		t.Skip("os-net-snmp plugin not installed")
	}
}

// TestGeneral sets every field, reads them back and restores the original
// settings. It does not reconfigure, so snmpd is never started.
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

	want := General{
		Enabled:         "0",
		Community:       "tfacccommunity",
		SysLocation:     "tf acc lab",
		SysContact:      "tf acc contact",
		L3Visibility:    "1",
		VersionOid:      "1",
		EnableAgentx:    "1",
		EnableObservium: "1",
		Listen:          api.SelectedMapList{"127.0.0.1"},
	}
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

func TestUser(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	u := &User{Enabled: "0", Username: "tfacc", Password: "tfaccpass1", EncKey: "tfaccenc1", ReadWrite: "0"}
	id, err := c.AddUser(ctx, u)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	deleted := false
	defer func() {
		if !deleted {
			_ = c.DeleteUser(ctx, id)
		}
	}()

	got, err := c.GetUser(ctx, id)
	if err != nil || !reflect.DeepEqual(got, u) {
		t.Fatalf("get: %+v, %v; want %+v", got, err, u)
	}
	u.ReadWrite, u.Password = "1", "tfaccpass2"
	if err := c.UpdateUser(ctx, id, u); err != nil {
		t.Fatal(err)
	}
	if got, err = c.GetUser(ctx, id); err != nil || !reflect.DeepEqual(got, u) {
		t.Fatalf("get after update: %+v, %v; want %+v", got, err, u)
	}
	if err := c.DeleteUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	var nf *errs.NotFoundError
	if _, err := c.GetUser(ctx, id); !errors.As(err, &nf) {
		t.Fatalf("get after delete: %v, want not found", err)
	}
}
