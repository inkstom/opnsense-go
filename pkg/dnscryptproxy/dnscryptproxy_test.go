package dnscryptproxy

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
		t.Skip("os-dnscrypt-proxy plugin not installed")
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
		g.ListenAddresses = api.SelectedMapList{"127.0.0.1:5354", "[::1]:5354"}
		g.MaxClients = "100"
		g.Ipv6Servers = "1"
		g.RequireDnssec = "1"
		g.Proxy = "127.0.0.1:9050"
		g.Timeout = "3000"
		g.TlsDisableSessionTickets = "1"
		g.FallbackResolver = "192.0.2.53:53"
		g.CacheSize = "1024"
		g.ServerList = api.SelectedMapList{"tfacc-a", "tfacc-b"}
		g.DisabledServerList = api.SelectedMapList{"tfacc-c"}
		g.RelayList = api.SelectedMapList{"tfacc-relay"}
	})
}

// TestDnsbl only saves the blocklist selection; it never downloads the lists.
func TestDnsbl(t *testing.T) {
	c := testController(t)
	roundTrip(t, c.DnsblGet, c.DnsblSet, func(w *DnsblWrapper) *Dnsbl { return &w.Dnsbl }, func(d *Dnsbl) {
		*d = Dnsbl{Enabled: "0", Type: api.SelectedMapList{"aa", "sb"}}
	})
}

func TestServer(t *testing.T) {
	c := testController(t)
	crud(t, &Server{Enabled: "0", Name: "tfacc", Stamp: "AQcAAAAAAAAADTE5Mi4wLjIuMTo4NDQz"},
		func(v *Server) { v.Enabled = "1"; v.Name = "tfacc-2" }, c.AddServer, c.GetServer, c.UpdateServer, c.DeleteServer)
}

func TestForward(t *testing.T) {
	c := testController(t)
	crud(t, &Forward{Enabled: "0", Domain: "tfacc.example.com", DnsServer: "192.0.2.53"},
		func(v *Forward) { v.DnsServer = "198.51.100.53" }, c.AddForward, c.GetForward, c.UpdateForward, c.DeleteForward)
}

func TestCloak(t *testing.T) {
	c := testController(t)
	crud(t, &Cloak{Enabled: "0", Name: "www.tfacc.*", Destination: "192.0.2.10"},
		func(v *Cloak) { v.Destination = "target.example.com" }, c.AddCloak, c.GetCloak, c.UpdateCloak, c.DeleteCloak)
}

func TestWhitelist(t *testing.T) {
	c := testController(t)
	crud(t, &Whitelist{Enabled: "0", Name: "*.tfacc.example.com", Description: "tf-acc"},
		func(v *Whitelist) { v.Description = "" }, c.AddWhitelist, c.GetWhitelist, c.UpdateWhitelist, c.DeleteWhitelist)
}
