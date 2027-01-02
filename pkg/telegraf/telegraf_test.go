package telegraf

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
		t.Skip("os-telegraf plugin not installed")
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

// crud adds v, reads it back, applies change, reads again and deletes it.
func crud[T any](t *testing.T, v *T, change func(*T), add func(context.Context, *T) (string, error), get func(context.Context, string) (*T, error), update func(context.Context, string, *T) error, del func(context.Context, string) error) {
	t.Helper()
	ctx := context.Background()
	id, err := add(ctx, v)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	deleted := false
	defer func() {
		if !deleted {
			_ = del(ctx, id)
		}
	}()
	got, err := get(ctx, id)
	if err != nil || !reflect.DeepEqual(got, v) {
		t.Fatalf("get: %+v, %v; want %+v", got, err, v)
	}
	change(v)
	if err := update(ctx, id, v); err != nil {
		t.Fatal(err)
	}
	if got, err = get(ctx, id); err != nil || !reflect.DeepEqual(got, v) {
		t.Fatalf("get after update: %+v, %v; want %+v", got, err, v)
	}
	if err := del(ctx, id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	var nf *errs.NotFoundError
	if _, err := get(ctx, id); !errors.As(err, &nf) {
		t.Fatalf("get after delete: %v, want not found", err)
	}
}

func TestGeneral(t *testing.T) {
	c := testController(t)
	roundTrip(t, c.GeneralGet, c.GeneralSet, func(w *GeneralWrapper) *General { return &w.General }, func(g *General) {
		g.Enabled = "0"
		g.Interval = "30"
		g.RoundInterval = "0"
		g.Hostname = "tfacc"
		g.Debug = "1"
	})
}

func TestInput(t *testing.T) {
	c := testController(t)
	roundTrip(t, c.InputGet, c.InputSet, func(w *InputWrapper) *Input { return &w.Input }, func(i *Input) {
		i.CpuPerCpu = "0"
		i.DiskIgnoreFs = api.SelectedMapList{"devfs", "tmpfs"}
		i.Pf = "1"
		i.PingCount = "3"
		i.PingHosts = api.SelectedMapList{"192.0.2.1", "198.51.100.1"}
		i.ApcupsdServer = "192.0.2.5"
	})
}

func TestOutput(t *testing.T) {
	c := testController(t)
	roundTrip(t, c.OutputGet, c.OutputSet, func(w *OutputWrapper) *Output { return &w.Output }, func(o *Output) {
		o.InfluxUrl = "http://192.0.2.10:8086"
		o.InfluxPassword = "tfaccsecret"
		o.PrometheusListen = "19273"
		o.PrometheusExclude = api.SelectedMapList{"gocollector"}
		o.MqttServers = api.SelectedMapList{"tcp://192.0.2.20:1883"}
		o.MqttQos = "1"
		o.MqttLayout = "batch"
		o.MqttDataFormat = "json"
		o.OpentelemetryCompression = "none"
	})
}

func TestKey(t *testing.T) {
	c := testController(t)
	crud(t, &Key{Enabled: "1", Name: "tfacc", Value: "v1"},
		func(v *Key) { v.Enabled = "0"; v.Value = "v2" }, c.AddKey, c.GetKey, c.UpdateKey, c.DeleteKey)
}
