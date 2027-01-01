package trust

import (
	"context"
	"slices"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// TestSettingsTLS sets the TLS policy fields, then shows a Set that leaves them
// nil keeps the stored values, and restores the original settings.
func TestSettingsTLS(t *testing.T) {
	controller := newController()
	ctx := context.Background()

	orig, err := controller.SettingsGet(ctx)
	if err != nil {
		t.Fatalf("SettingsGet failed: %v", err)
	}
	t.Cleanup(func() {
		if _, err := controller.SettingsSet(ctx, &orig.Trust); err != nil {
			t.Errorf("restoring trust settings: %v", err)
		}
	})

	s := orig.Trust
	s.Ciphersuites = &api.SelectedMapList{"TLS_AES_256_GCM_SHA384"}
	s.SignatureAlgorithms = &api.SelectedMapList{"ECDSA+SHA256", "RSA+SHA256"}
	s.Groups = &api.SelectedMapList{"X25519"}
	minProto, minDTLS := api.SelectedMap("TLSv1.2"), api.SelectedMap("DTLSv1.2")
	s.MinProtocol, s.MinProtocolDTLS = &minProto, &minDTLS
	if _, err := controller.SettingsSet(ctx, &s); err != nil {
		t.Fatalf("SettingsSet failed: %v", err)
	}

	check := func(stage string) {
		t.Helper()
		got, err := controller.SettingsGet(ctx)
		if err != nil {
			t.Fatalf("SettingsGet (%s) failed: %v", stage, err)
		}
		g := got.Trust
		if g.Ciphersuites == nil || !slices.Equal(*g.Ciphersuites, []string{"TLS_AES_256_GCM_SHA384"}) {
			t.Errorf("%s: Ciphersuites = %v", stage, g.Ciphersuites)
		}
		if g.SignatureAlgorithms == nil || !slices.Equal(*g.SignatureAlgorithms, []string{"ECDSA+SHA256", "RSA+SHA256"}) {
			t.Errorf("%s: SignatureAlgorithms = %v", stage, g.SignatureAlgorithms)
		}
		if g.Groups == nil || !slices.Equal(*g.Groups, []string{"X25519"}) {
			t.Errorf("%s: Groups = %v", stage, g.Groups)
		}
		if g.MinProtocol == nil || *g.MinProtocol != "TLSv1.2" || g.MinProtocolDTLS == nil || *g.MinProtocolDTLS != "DTLSv1.2" {
			t.Errorf("%s: MinProtocol = %v, MinProtocolDTLS = %v", stage, g.MinProtocol, g.MinProtocolDTLS)
		}
	}
	check("after set")

	// A caller that doesn't know the new fields sends none of them.
	s.Ciphersuites, s.SignatureAlgorithms, s.Groups, s.MinProtocol, s.MinProtocolDTLS = nil, nil, nil, nil, nil
	if _, err := controller.SettingsSet(ctx, &s); err != nil {
		t.Fatalf("SettingsSet without TLS fields failed: %v", err)
	}
	check("after set without TLS fields")
}
