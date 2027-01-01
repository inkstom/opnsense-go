package unbound

import (
	"context"
	"os"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func newTestController() Controller {
	return Controller{Api: api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})}
}

func ptr[T any](v T) *T { return &v }

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// TestHostOverrideAddPtrTxtData round-trips addptr and txtdata, checks that an
// update leaving them unset keeps them, and that txtdata can be cleared.
func TestHostOverrideAddPtrTxtData(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	host := &HostOverride{Enabled: "1", Hostname: "tfacc-txt", Domain: "example.com", Type: "TXT",
		AddPtr: "0", TxtData: ptr("v=tfacc1")}
	id, err := c.AddHostOverride(ctx, host)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		if err := c.DeleteHostOverride(ctx, id); err != nil {
			t.Errorf("delete: %v", err)
		}
	})

	got, err := c.GetHostOverride(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.AddPtr != "0" || deref(got.TxtData) != "v=tfacc1" {
		t.Fatalf("not stored: addptr %q txtdata %q", got.AddPtr, deref(got.TxtData))
	}

	// A caller that doesn't know the new fields must not wipe them.
	old := &HostOverride{Enabled: "1", Hostname: "tfacc-txt", Domain: "example.com", Type: "TXT", Description: "tfacc"}
	if err := c.UpdateHostOverride(ctx, id, old); err != nil {
		t.Fatalf("update unset: %v", err)
	}
	if got, err = c.GetHostOverride(ctx, id); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.AddPtr != "0" || deref(got.TxtData) != "v=tfacc1" || got.Description != "tfacc" {
		t.Fatalf("unset update changed fields: %+v", got)
	}

	// An empty pointer clears txtdata.
	host.Type, host.Server, host.TxtData = "A", "192.0.2.10", ptr("")
	if err := c.UpdateHostOverride(ctx, id, host); err != nil {
		t.Fatalf("update clear: %v", err)
	}
	if got, err = c.GetHostOverride(ctx, id); err != nil {
		t.Fatalf("get: %v", err)
	}
	if deref(got.TxtData) != "" || got.Server != "192.0.2.10" {
		t.Fatalf("txtdata not cleared: %+v", got)
	}
}

// TestForwardNewFields does the same for description, forward_first and
// forward_tcp_upstream on both the forward and the DoT endpoints.
func TestForwardNewFields(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	fwd := &Forward{Enabled: "0", Domain: "tfacc.example.com", Type: "forward", Server: "192.0.2.53", Port: "53",
		ForwardFirst: "1", ForwardTcpUpstream: "1", Description: ptr("tfacc forward")}
	id, err := c.AddForward(ctx, fwd)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() {
		if err := c.DeleteForward(ctx, id); err != nil {
			t.Errorf("delete: %v", err)
		}
	})
	check := func(first, tcp, desc string) {
		t.Helper()
		got, err := c.GetForward(ctx, id)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if got.ForwardFirst != first || got.ForwardTcpUpstream != tcp || deref(got.Description) != desc {
			t.Fatalf("got forward_first %q forward_tcp_upstream %q description %q, want %q %q %q",
				got.ForwardFirst, got.ForwardTcpUpstream, deref(got.Description), first, tcp, desc)
		}
	}
	check("1", "1", "tfacc forward")

	if err := c.UpdateForward(ctx, id, &Forward{Enabled: "0", Domain: "tfacc.example.com", Type: "forward", Server: "192.0.2.54", Port: "53"}); err != nil {
		t.Fatalf("update unset: %v", err)
	}
	check("1", "1", "tfacc forward")

	if err := c.UpdateDot(ctx, id, &Dot{Enabled: "0", Domain: "tfacc.example.com", Type: "dot", Server: "192.0.2.54", Port: "853",
		ForwardFirst: "0", ForwardTcpUpstream: "0", Description: ptr("")}); err != nil {
		t.Fatalf("update dot clear: %v", err)
	}
	check("0", "0", "")
}

// TestSettingsSafeSearchProviders round-trips general.safesearch_providers
// (OPNsense 26.7.11 and later) and checks that leaving it nil keeps it.
func TestSettingsSafeSearchProviders(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	resp, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	orig := resp.Unbound
	if orig.General.SafeSearchProviders == nil {
		t.Skip("general.safesearch_providers needs OPNsense 26.7.11 or later")
	}
	t.Cleanup(func() {
		if _, err := c.SettingsUpdate(ctx, &orig); err != nil {
			t.Errorf("restore: %v", err)
		}
	})

	updated := orig
	updated.General.SafeSearchProviders = &api.SelectedMapList{"bing", "google"}
	if _, err := c.SettingsUpdate(ctx, &updated); err != nil {
		t.Fatalf("update: %v", err)
	}
	updated.General.SafeSearchProviders = nil
	if _, err := c.SettingsUpdate(ctx, &updated); err != nil {
		t.Fatalf("update unset: %v", err)
	}
	if resp, err = c.SettingsGet(ctx); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := deref(resp.Unbound.General.SafeSearchProviders); len(got) != 2 || got[0] != "bing" || got[1] != "google" {
		t.Fatalf("safesearch_providers = %v, want [bing google]", got)
	}
}
