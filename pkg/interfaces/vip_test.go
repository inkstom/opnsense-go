package interfaces

import (
	"context"
	"os"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestVip(t *testing.T) {
	opnsenseURL := os.Getenv("OPNSENSE_URI")
	opnsenseKey := os.Getenv("OPNSENSE_API_KEY")
	opnsenseSecret := os.Getenv("OPNSENSE_API_SECRET")

	apiClient := api.NewClient(api.Options{
		Uri:           opnsenseURL,
		APIKey:        opnsenseKey,
		APISecret:     opnsenseSecret,
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})

	controller := Controller{Api: apiClient}
	ctx := context.Background()

	// new vip object
	vip := &Vip{
		Interface:   "wan",
		Mode:        "proxyarp",
		Network:     "192.168.0.195/32",
		Description: "Test VIP",
		Gateway:     "",
		NoBind:      "1",
		NoExpand:    "1",
		NoSync:      "1",
	}

	// CREATE
	key, err := controller.AddVip(ctx, vip)
	if err != nil {
		t.Fatalf("Failed to add VIP: %v", err)
	}
	t.Logf("Added VIP with key: %s", key)

	// READ
	got, err := controller.GetVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to get VIP: %v", err)
	}
	if got.Interface != vip.Interface {
		t.Errorf("Interface mismatch: got %s, want %s", got.Interface, vip.Interface)
	}
	if got.Mode != vip.Mode {
		t.Errorf("Mode mismatch: got %s, want %s", got.Mode, vip.Mode)
	}
	if got.Network != vip.Network {
		t.Errorf("Network mismatch: got %s, want %s", got.Network, vip.Network)
	}
	if got.Description != vip.Description {
		t.Errorf("Description mismatch: got %s, want %s", got.Description, vip.Description)
	}
	if got.Gateway != vip.Gateway {
		t.Errorf("Gateway mismatch: got %s, want %s", got.Gateway, vip.Gateway)
	}
	if got.NoBind != vip.NoBind {
		t.Errorf("NoBind mismatch: got %s, want %s", got.NoBind, vip.NoBind)
	}

	if got.NoExpand != "1" || got.NoSync != "1" {
		t.Errorf("NoExpand/NoSync mismatch: got %s/%s, want 1/1", got.NoExpand, got.NoSync)
	}

	// UPDATE, leaving NoExpand/NoSync empty: they are not sent and must stay set.
	vip.Network = "192.168.0.195/32" // change VIP
	vip.Description = "Updated VIP"
	vip.NoExpand, vip.NoSync = "", ""
	err = controller.UpdateVip(ctx, key, vip)
	if err != nil {
		t.Fatalf("Failed to update VIP: %v", err)
	}

	// READ after update
	updated, err := controller.GetVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to get updated VIP: %v", err)
	}
	if updated.Network != "192.168.0.195/32" {
		t.Errorf("Network mismatch after update: got %s, want %s", updated.Network, "192.168.0.195/32")
	}
	if updated.Description != "Updated VIP" {
		t.Errorf("Description mismatch after update: got %s, want %s", updated.Description, "Updated VIP")
	}
	if updated.NoExpand != "1" || updated.NoSync != "1" {
		t.Errorf("NoExpand/NoSync lost on update without them: got %s/%s", updated.NoExpand, updated.NoSync)
	}

	// DELETE
	err = controller.DeleteVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to delete VIP: %v", err)
	}
	t.Logf("Deleted VIP with key: %s", key)
}

func TestVipCarp(t *testing.T) {
	apiClient := api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})
	controller := Controller{Api: apiClient}
	ctx := context.Background()

	vip := &Vip{
		Interface:   "wan",
		Mode:        "carp",
		Network:     "192.0.2.40/24",
		Description: "Test CARP VIP",
		Password:    "carp-test-pw",
		Vhid:        "211",
		Advbase:     "2",
		Advskew:     "100",
		Peer:        new("192.0.2.50"),
	}
	key, err := controller.AddVip(ctx, vip)
	if err != nil {
		t.Fatalf("Failed to add CARP VIP: %v", err)
	}
	t.Cleanup(func() {
		if err := controller.DeleteVip(ctx, key); err != nil {
			t.Errorf("Failed to delete CARP VIP: %v", err)
		}
	})

	got, err := controller.GetVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to get CARP VIP: %v", err)
	}
	if got.Mode != "carp" || got.Vhid != "211" || got.Advbase != "2" || got.Advskew != "100" {
		t.Errorf("CARP fields mismatch: got mode=%s vhid=%s advbase=%s advskew=%s", got.Mode, got.Vhid, got.Advbase, got.Advskew)
	}
	if got.Password != vip.Password {
		t.Errorf("Password mismatch: got %q, want %q", got.Password, vip.Password)
	}
	if got.Peer == nil || *got.Peer != "192.0.2.50" || got.Peer6 == nil || *got.Peer6 != "" {
		t.Errorf("Peer mismatch: got peer=%v peer6=%v", got.Peer, got.Peer6)
	}

	// Advbase/Advskew are omitted when empty and a nil Peer is left out, so a
	// caller that doesn't set them keeps the stored values.
	vip.Password = "carp-test-pw2"
	vip.Advbase = ""
	vip.Advskew = "50"
	vip.Peer = nil
	if err := controller.UpdateVip(ctx, key, vip); err != nil {
		t.Fatalf("Failed to update CARP VIP: %v", err)
	}
	kept, err := controller.GetVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to get updated CARP VIP: %v", err)
	}
	if kept.Peer == nil || *kept.Peer != "192.0.2.50" {
		t.Errorf("a nil Peer changed the stored peer: got %v", kept.Peer)
	}

	vip.Peer = new("") // back to multicast
	if err := controller.UpdateVip(ctx, key, vip); err != nil {
		t.Fatalf("Failed to update CARP VIP: %v", err)
	}
	updated, err := controller.GetVip(ctx, key)
	if err != nil {
		t.Fatalf("Failed to get updated CARP VIP: %v", err)
	}
	if updated.Advbase != "2" || updated.Advskew != "50" || updated.Password != "carp-test-pw2" || updated.Peer == nil || *updated.Peer != "" {
		t.Errorf("After update: advbase=%s advskew=%s password=%q peer=%v", updated.Advbase, updated.Advskew, updated.Password, updated.Peer)
	}
}
