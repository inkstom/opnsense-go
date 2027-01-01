package wireguard

import (
	"context"
	"os"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// TestPeerGeneratorFields covers the peer generator storage on servers
// (endpoint, peer_dns, allowed_ips) and clients (privkey): an update that
// leaves them nil keeps the stored values, "" clears them.
// allowed_ips and privkey need OPNsense 26.7.3; older versions don't return them.
func TestPeerGeneratorFields(t *testing.T) {
	controller := Controller{Api: api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})}
	ctx := context.Background()
	str := func(s string) *string { return &s }

	client := &Client{
		Enabled:       "0",
		Name:          "tfacc-peergen-client",
		PublicKey:     "ng28gpVw6F9YYsXTdPtfglAsGU1ET+ePrTFDfOzGniw=",
		TunnelAddress: api.SelectedMapList{"192.0.2.2/32"},
		PrivateKey:    str("iEn5o1vV+ijYQiWXjV9qprTCeOcx2g2VDmMwLcmp5Vk="),
	}
	clientID, err := controller.AddClient(ctx, client)
	if err != nil {
		t.Fatalf("AddClient failed: %v", err)
	}
	t.Cleanup(func() {
		if err := controller.DeleteClient(ctx, clientID); err != nil {
			t.Errorf("DeleteClient: %v", err)
		}
	})

	server := &Server{
		Enabled:       "0",
		Name:          "tfacc-peergen-server",
		PrivateKey:    "iD8W5IupKNnbt18tFt9PxpTLlBeBu+yxEUseLQT3OVQ=",
		PublicKey:     "N6z94WfQPp2uLMs2uPA2CASRZBdPXUCJcZyrFufTkVE=",
		DisableRoutes: "0",
		Endpoint:      str("vpn.example.com:51820"),
		PeerDNS:       str("192.0.2.53"),
		AllowedIPs:    str("0.0.0.0/0,::/0"),
	}
	serverID, err := controller.AddServer(ctx, server)
	if err != nil {
		t.Fatalf("AddServer failed: %v", err)
	}
	t.Cleanup(func() {
		if err := controller.DeleteServer(ctx, serverID); err != nil {
			t.Errorf("DeleteServer: %v", err)
		}
	})

	if c, err := controller.GetClient(ctx, clientID); err != nil || c.PrivateKey == nil {
		t.Skipf("client privkey not returned (needs OPNsense 26.7.3): %v", err)
	}

	check := func(stage, endpoint, peerDNS, allowedIPs, privkey string) {
		t.Helper()
		s, err := controller.GetServer(ctx, serverID)
		if err != nil {
			t.Fatalf("GetServer (%s): %v", stage, err)
		}
		if deref(s.Endpoint) != endpoint || deref(s.PeerDNS) != peerDNS || deref(s.AllowedIPs) != allowedIPs {
			t.Errorf("%s: server endpoint=%q peer_dns=%q allowed_ips=%q, want %q %q %q",
				stage, deref(s.Endpoint), deref(s.PeerDNS), deref(s.AllowedIPs), endpoint, peerDNS, allowedIPs)
		}
		c, err := controller.GetClient(ctx, clientID)
		if err != nil {
			t.Fatalf("GetClient (%s): %v", stage, err)
		}
		if deref(c.PrivateKey) != privkey {
			t.Errorf("%s: client privkey=%q, want %q", stage, deref(c.PrivateKey), privkey)
		}
	}
	check("create", "vpn.example.com:51820", "192.0.2.53", "0.0.0.0/0,::/0", "iEn5o1vV+ijYQiWXjV9qprTCeOcx2g2VDmMwLcmp5Vk=")

	// Callers that don't set the new fields must not wipe them.
	server.Endpoint, server.PeerDNS, server.AllowedIPs = nil, nil, nil
	server.Name = "tfacc-peergen-server2"
	if err := controller.UpdateServer(ctx, serverID, server); err != nil {
		t.Fatalf("UpdateServer failed: %v", err)
	}
	client.PrivateKey = nil
	client.Name = "tfacc-peergen-client2"
	if err := controller.UpdateClient(ctx, clientID, client); err != nil {
		t.Fatalf("UpdateClient failed: %v", err)
	}
	check("update with nil fields", "vpn.example.com:51820", "192.0.2.53", "0.0.0.0/0,::/0", "iEn5o1vV+ijYQiWXjV9qprTCeOcx2g2VDmMwLcmp5Vk=")

	server.Endpoint, server.PeerDNS, server.AllowedIPs = str(""), str(""), str("")
	if err := controller.UpdateServer(ctx, serverID, server); err != nil {
		t.Fatalf("UpdateServer (clear) failed: %v", err)
	}
	client.PrivateKey = str("")
	if err := controller.UpdateClient(ctx, clientID, client); err != nil {
		t.Fatalf("UpdateClient (clear) failed: %v", err)
	}
	check("clear", "", "", "", "")
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
