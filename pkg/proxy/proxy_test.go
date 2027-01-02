package proxy

import (
	"context"
	"encoding/json"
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
		t.Skip("os-squid plugin not installed")
	}
}

// TestPacUnmarshalEmpty covers the {"pac":[]} reply for an unknown UUID.
func TestPacUnmarshalEmpty(t *testing.T) {
	var w struct {
		Pac PacRule `json:"pac"`
	}
	if err := json.Unmarshal([]byte(`{"pac":[]}`), &w); err != nil || !reflect.ValueOf(w.Pac).IsZero() {
		t.Fatalf("got %+v, %v; want zero value", w.Pac, err)
	}
	if err := json.Unmarshal([]byte(`{"pac":{"rule":{"description":"x","join_type":{"or":{"value":"Or","selected":1}}}}}`), &w); err != nil {
		t.Fatal(err)
	}
	if w.Pac.Rule.Description != "x" || w.Pac.Rule.JoinType != "or" {
		t.Fatalf("got %+v", w.Pac.Rule)
	}
}

// TestSettings sets a field in every section, reads them back and restores
// the original settings. It does not reconfigure, so the proxy never starts.
func TestSettings(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.SettingsSet(ctx, &orig.Proxy); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := orig.Proxy
	want.General.VisibleHostname = "tfacc-proxy"
	want.General.Logging.Enable.StoreLog = "0"
	want.General.Logging.Target = "syslog"
	want.General.AlternateDNSservers = api.SelectedMapList{"192.0.2.53"}
	want.General.Cache.Local.CacheMem = "128"
	want.General.Traffic.MaxDownloadSize = "2048"
	want.General.Parentproxy.Host = "192.0.2.10"
	want.General.Parentproxy.Port = "3128"
	want.Forward.Port = "13128"
	want.Forward.ACL.WhiteList = api.SelectedMapList{"example.com", "example.net"}
	want.Forward.ACL.Youtube = "moderate"
	want.Forward.ICAP.RequestURL = "icap://192.0.2.20:1344/reqmod"
	want.Forward.Authentication.Realm = "tfacc"
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Proxy, want) {
		t.Fatalf("read back %+v, want %+v", got.Proxy, want)
	}
}

// crud adds v, reads it back, applies change, reads again and deletes it.
func crud[T any](t *testing.T, v *T, change func(*T), add func(context.Context, *T) (string, error), get func(context.Context, string) (*T, error), update func(context.Context, string, *T) error, del func(context.Context, string) error) string {
	t.Helper()
	ctx := context.Background()
	id, err := add(ctx, v)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = del(ctx, id) })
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
	return id
}

func notFound(t *testing.T, err error) {
	t.Helper()
	var nf *errs.NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("got %v, want not found", err)
	}
}

// TestRemoteBlacklist only stores the list; nothing fetches it.
func TestRemoteBlacklist(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	id := crud(t, &RemoteBlacklist{Enabled: "0", Filename: "tfacc", Url: "https://192.0.2.1/bl.tar.gz", Password: "tfacc pw", SslNoVerify: "0", Description: "tfacc"},
		func(v *RemoteBlacklist) { v.Enabled = "1"; v.Username = "tfacc"; v.SslNoVerify = "1" },
		c.AddRemoteBlacklist, c.GetRemoteBlacklist, c.UpdateRemoteBlacklist, c.DeleteRemoteBlacklist)
	if err := c.DeleteRemoteBlacklist(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, err := c.GetRemoteBlacklist(ctx, id)
	notFound(t, err)
}

// TestPac builds a proxy, a match and a rule that references both.
func TestPac(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	pid := crud(t, &PacProxy{Proxy: PacProxyItem{Name: "tfacc", ProxyType: "PROXY", Url: "192.0.2.10:3128"}},
		func(v *PacProxy) { v.Proxy.ProxyType = "DIRECT"; v.Proxy.Url = ""; v.Proxy.Description = "tfacc" },
		c.AddPacProxy, c.GetPacProxy, c.UpdatePacProxy, c.DeletePacProxy)
	mid := crud(t, &PacMatch{Match: PacMatchItem{Name: "tfacc", MatchType: "hostname_matches", Hostname: "*.example.com", Negate: "0",
		DateFrom: "JAN", DateTo: "DEC", WeekdayFrom: "MON", WeekdayTo: "SUN"}},
		func(v *PacMatch) {
			v.Match.MatchType = "destination_in_net"
			v.Match.Hostname = ""
			v.Match.Network = "192.0.2.0/24"
			v.Match.Negate = "1"
		},
		c.AddPacMatch, c.GetPacMatch, c.UpdatePacMatch, c.DeletePacMatch)
	rid := crud(t, &PacRule{Rule: PacRuleItem{Enabled: "0", Matches: api.SelectedMapList{mid}, JoinType: "and", MatchType: "if",
		Proxies: api.SelectedMapListOrdered{pid}}},
		func(v *PacRule) {
			v.Rule.Enabled = "1"
			v.Rule.JoinType = "or"
			v.Rule.MatchType = "unless"
			v.Rule.Description = "tfacc"
		},
		c.AddPacRule, c.GetPacRule, c.UpdatePacRule, c.DeletePacRule)

	for _, del := range []func() error{
		func() error { return c.DeletePacRule(ctx, rid) },
		func() error { return c.DeletePacMatch(ctx, mid) },
		func() error { return c.DeletePacProxy(ctx, pid) },
	} {
		if err := del(); err != nil {
			t.Fatal(err)
		}
	}
	_, err := c.GetPacRule(ctx, rid)
	notFound(t, err)
	_, err = c.GetPacMatch(ctx, mid)
	notFound(t, err)
	_, err = c.GetPacProxy(ctx, pid)
	notFound(t, err)
}
