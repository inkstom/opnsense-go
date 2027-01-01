package ids

import (
	"context"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestSettings(t *testing.T) {
	c := &Controller{Api: api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})}
	ctx := context.Background()

	before, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatalf("SettingsGet: %v", err)
	}
	t.Cleanup(func() {
		if res, err := c.SettingsSet(ctx, &before.IDS); err != nil || res.Result != "saved" {
			t.Errorf("SettingsSet (restore) = %+v, %v", res, err)
		}
	})

	// Leave IDS disabled: only the stored settings are under test.
	want := before.IDS
	want.General.AlertSaveLogs = "7"
	want.General.AlertLogrotate = "D0"
	want.General.HomeNet = api.SelectedMapList{"192.0.2.0/24", "198.51.100.0/24"}
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet = %+v, %v", res, err)
	}

	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatalf("SettingsGet after set: %v", err)
	}
	g := got.IDS.General
	if g.AlertSaveLogs != "7" || g.AlertLogrotate != "D0" || !slices.Equal(g.HomeNet, want.General.HomeNet) ||
		g.Enabled != before.IDS.General.Enabled || g.Mode != before.IDS.General.Mode {
		t.Fatalf("SettingsGet after set = %+v", g)
	}

	// Detect and eve logging round-trip.
	want.General.Detect = &SettingsDetect{Profile: "custom", ToClientGroups: "5", ToServerGroups: "30"}
	want.General.EveLog = &SettingsEveLog{
		HTTP: SettingsEveLogHTTP{Enable: "1", Extended: "1", DumpAllHeaders: "both"},
		TLS:  SettingsEveLogTLS{Enable: "1", Extended: "0", SessionResumption: "1", Custom: api.SelectedMapList{"ja4", "sni"}},
		QUIC: before.IDS.General.EveLog.QUIC,
	}
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet detect/eveLog = %+v, %v", res, err)
	}
	if got, err = c.SettingsGet(ctx); err != nil {
		t.Fatalf("SettingsGet after detect/eveLog: %v", err)
	}
	g = got.IDS.General
	if *g.Detect != *want.General.Detect || !reflect.DeepEqual(*g.EveLog, *want.General.EveLog) {
		t.Fatalf("SettingsGet detect/eveLog = %+v %+v", g.Detect, g.EveLog)
	}

	// A caller that leaves Detect and EveLog nil must not wipe them.
	unset := want
	unset.General.Detect, unset.General.EveLog = nil, nil
	unset.General.AlertSaveLogs = "8"
	if res, err := c.SettingsSet(ctx, &unset); err != nil || res.Result != "saved" {
		t.Fatalf("SettingsSet without detect/eveLog = %+v, %v", res, err)
	}
	if got, err = c.SettingsGet(ctx); err != nil {
		t.Fatalf("SettingsGet after unset set: %v", err)
	}
	g = got.IDS.General
	if g.AlertSaveLogs != "8" || *g.Detect != *want.General.Detect || !reflect.DeepEqual(*g.EveLog, *want.General.EveLog) {
		t.Fatalf("SettingsGet after set without detect/eveLog = %+v %+v %+v", g.AlertSaveLogs, g.Detect, g.EveLog)
	}
}
