package ipsec

import (
	"context"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestIPsecSettings(t *testing.T) {
	c := newPoolTestController()
	ctx := context.Background()

	before, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatalf("SettingsGet: %v", err)
	}
	t.Cleanup(func() {
		_, _ = c.SettingsSet(ctx, &before.Ipsec)
		_ = c.Api.ReconfigureService(ctx, "/ipsec/service/reconfigure")
	})

	want := before.Ipsec
	want.General.DisableVpnRules = "1"
	want.General.PassthroughNetworks = api.SelectedMapList{"192.0.2.0/24", "198.51.100.0/24"}
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet = %+v, %v", res, err)
	}
	if err := c.Api.ReconfigureService(ctx, "/ipsec/service/reconfigure"); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}
	got, err := c.SettingsGet(ctx)
	g := got.Ipsec.General
	if err != nil || g.DisableVpnRules != "1" || len(g.PassthroughNetworks) != 2 || len(g.UserSource) != 0 {
		t.Fatalf("SettingsGet after set = %+v, %v", g, err)
	}
}

func TestIPsecSettingsCharon(t *testing.T) {
	c := newPoolTestController()
	ctx := context.Background()

	before, err := c.SettingsGet(ctx)
	if err != nil || before.Ipsec.Charon == nil {
		t.Fatalf("SettingsGet = %+v, %v", before, err)
	}
	t.Cleanup(func() {
		_, _ = c.SettingsSet(ctx, &before.Ipsec)
		_ = c.Api.ReconfigureService(ctx, "/ipsec/service/reconfigure")
	})

	want := before.Ipsec
	ch := *before.Ipsec.Charon
	ch.Threads = "8"
	ch.RetransmitTimeout = "2.5"
	ch.Syslog.Daemon.Ike = "2"
	ch.Plugins.Attr.DNS = api.SelectedMapList{"192.0.2.53"}
	ch.Plugins.Attr.PFSGroup = "14"
	ch.Plugins.XauthPAM.PAMService = "test-ipsec"
	want.Charon = &ch
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet = %+v, %v", res, err)
	}
	check := func(step string) {
		t.Helper()
		got, err := c.SettingsGet(ctx)
		if err != nil || got.Ipsec.Charon == nil {
			t.Fatalf("%s: SettingsGet = %+v, %v", step, got, err)
		}
		g := got.Ipsec.Charon
		if g.Threads != "8" || g.RetransmitTimeout != "2.5" || g.Syslog.Daemon.Ike != "2" || g.Syslog.Daemon.Cfg != ch.Syslog.Daemon.Cfg ||
			!sliceEqual(g.Plugins.Attr.DNS, api.SelectedMapList{"192.0.2.53"}) || g.Plugins.Attr.PFSGroup != "14" ||
			g.Plugins.XauthPAM.PAMService != "test-ipsec" {
			t.Fatalf("%s: charon = %+v", step, *g)
		}
	}
	check("set")

	// A caller that only sends general must leave charon alone.
	want.Charon = nil
	want.General.PreferredOldSa = "1"
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet (general only) = %+v, %v", res, err)
	}
	check("general only")
}
