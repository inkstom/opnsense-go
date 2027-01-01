package ipsec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
	"github.com/browningluke/opnsense-go/pkg/trust"
)

func TestIPsecAuth(t *testing.T) {
	opnsense_url := os.Getenv("OPNSENSE_URI")
	opnsense_key := os.Getenv("OPNSENSE_API_KEY")
	opnsense_secret := os.Getenv("OPNSENSE_API_SECRET")

	api_client := api.NewClient(api.Options{
		Uri:           opnsense_url,
		APIKey:        opnsense_key,
		APISecret:     opnsense_secret,
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})

	controller := Controller{
		Api: api_client,
	}
	ctx := context.Background()

	proposals := api.SelectedMapList{
		"aes256-sha256-modp2048",
	}
	local_addresses := api.SelectedMapList{
		"192.168.1.1",
	}
	remote_addresses := api.SelectedMapList{
		"192.168.1.2",
	}
	ipsec_connection := &IPsecConnection{
		Enabled:                "1",
		Proposals:              proposals,
		Unique:                 "no",
		Aggressive:             "0",
		Version:                "2",
		Mobike:                 "1",
		LocalAddresses:         local_addresses,
		RemoteAddresses:        remote_addresses,
		LocalPort:              "",
		RemotePort:             "",
		UDPEncapsulation:       "0",
		ReauthenticationTime:   "0",
		RekeyTime:              "28800",
		IKELifetime:            "86400",
		DPDDelay:               "120",
		DPDTimeout:             "540",
		IPPools:                api.SelectedMapList{},
		SendCertificateRequest: "1",
		SendCertificate:        "always",
		KeyingTries:            "3",
		Description:            "Test IPsec Connection",
	}
	conn_key, err := controller.AddIPsecConnection(ctx, ipsec_connection)
	if err != nil {
		t.Fatalf("Failed to add IPsec Connection: %v", err)
	}
	t.Logf("Added IPsec Connection with key: %s", conn_key)

	connection := api.SelectedMap(conn_key)

	ipsec_auth_local := &IPsecAuthLocal{
		Enabled:        "1",
		Connection:     connection,
		Round:          "1",
		Authentication: "psk",
		Id:             "test-auth-local",
		EAPId:          "",
		Certificates:   api.SelectedMapList{},
		PublicKeys:     api.SelectedMapList{},
		Description:    "Test IPsec Auth Local",
	}

	local_auth_key, err := controller.AddIPsecAuthLocal(ctx, ipsec_auth_local)
	if err != nil {
		t.Fatalf("Failed to add IPsec Auth Local: %v", err)
	}
	t.Logf("Added IPsec Auth Local with ID: %s", local_auth_key)

	retrieved_auth_local, err := controller.GetIPsecAuthLocal(ctx, local_auth_key)
	if err != nil {
		t.Fatalf("Failed to get IPsec Auth Local: %v", err)
	}
	t.Logf("Retrieved IPsec Auth Local: %+v", retrieved_auth_local)

	if retrieved_auth_local.Id != ipsec_auth_local.Id {
		t.Errorf("Retrieved ID %s does not match original ID %s", retrieved_auth_local.Id, ipsec_auth_local.Id)
	}
	if retrieved_auth_local.Description != ipsec_auth_local.Description {
		t.Errorf("Retrieved Description %s does not match original Description %s", retrieved_auth_local.Description, ipsec_auth_local.Description)
	}
	if retrieved_auth_local.Enabled != ipsec_auth_local.Enabled {
		t.Errorf("Retrieved Enabled %s does not match original Enabled %s", retrieved_auth_local.Enabled, ipsec_auth_local.Enabled)
	}
	if retrieved_auth_local.Round != ipsec_auth_local.Round {
		t.Errorf("Retrieved Round %s does not match original Round %s", retrieved_auth_local.Round, ipsec_auth_local.Round)
	}
	if retrieved_auth_local.Authentication != ipsec_auth_local.Authentication {
		t.Errorf("Retrieved Authentication %s does not match original Authentication %s", retrieved_auth_local.Authentication, ipsec_auth_local.Authentication)
	}
	if retrieved_auth_local.Connection != ipsec_auth_local.Connection {
		t.Errorf("Retrieved Connection %s does not match original Connection %s", retrieved_auth_local.Connection, ipsec_auth_local.Connection)
	}
	if !sliceEqual(retrieved_auth_local.Certificates, ipsec_auth_local.Certificates) {
		t.Errorf("Retrieved Certificates %v does not match original Certificates %v", retrieved_auth_local.Certificates, ipsec_auth_local.Certificates)
	}
	if !sliceEqual(retrieved_auth_local.PublicKeys, ipsec_auth_local.PublicKeys) {
		t.Errorf("Retrieved PublicKeys %v does not match original PublicKeys %v", retrieved_auth_local.PublicKeys, ipsec_auth_local.PublicKeys)
	}
	if retrieved_auth_local.EAPId != ipsec_auth_local.EAPId {
		t.Errorf("Retrieved EAPId %s does not match original EAPId %s", retrieved_auth_local.EAPId, ipsec_auth_local.EAPId)
	}

	ipsec_auth_local.Description = "Updated Test IPsec Auth Local"
	err = controller.UpdateIPsecAuthLocal(ctx, local_auth_key, ipsec_auth_local)
	if err != nil {
		t.Fatalf("Failed to update IPsec Auth Local: %v", err)
	}
	t.Logf("Updated IPsec Auth Local with ID: %s", local_auth_key)

	err = controller.DeleteIPsecAuthLocal(ctx, local_auth_key)
	if err != nil {
		t.Fatalf("Failed to delete IPsec Auth Local: %v", err)
	}

	ipsec_auth_remote := &IPsecAuthRemote{
		Enabled:        "1",
		Connection:     connection,
		Round:          "1",
		Authentication: "psk",
		Id:             "test-auth-remote",
		EAPId:          "",
		Certificates:   api.SelectedMapList{},
		PublicKeys:     api.SelectedMapList{},
		Description:    "Test IPsec Auth Remote",
	}

	remote_auth_key, err := controller.AddIPsecAuthRemote(ctx, ipsec_auth_remote)
	if err != nil {
		t.Fatalf("Failed to add IPsec Auth Remote: %v", err)
	}
	t.Logf("Added IPsec Auth Remote with ID: %s", remote_auth_key)

	retrieved_auth_remote, err := controller.GetIPsecAuthRemote(ctx, remote_auth_key)
	if err != nil {
		t.Fatalf("Failed to get IPsec Auth Local: %v", err)
	}
	t.Logf("Retrieved IPsec Auth Local: %+v", retrieved_auth_remote)

	if retrieved_auth_remote.Id != ipsec_auth_remote.Id {
		t.Errorf("Retrieved ID %s does not match original ID %s", retrieved_auth_remote.Id, ipsec_auth_remote.Id)
	}
	if retrieved_auth_remote.Description != ipsec_auth_remote.Description {
		t.Errorf("Retrieved Description %s does not match original Description %s", retrieved_auth_remote.Description, ipsec_auth_remote.Description)
	}
	if retrieved_auth_remote.Enabled != ipsec_auth_remote.Enabled {
		t.Errorf("Retrieved Enabled %s does not match original Enabled %s", retrieved_auth_remote.Enabled, ipsec_auth_remote.Enabled)
	}
	if retrieved_auth_remote.Round != ipsec_auth_remote.Round {
		t.Errorf("Retrieved Round %s does not match original Round %s", retrieved_auth_remote.Round, ipsec_auth_remote.Round)
	}
	if retrieved_auth_remote.Authentication != ipsec_auth_remote.Authentication {
		t.Errorf("Retrieved Authentication %s does not match original Authentication %s", retrieved_auth_remote.Authentication, ipsec_auth_remote.Authentication)
	}
	if retrieved_auth_remote.Connection != ipsec_auth_remote.Connection {
		t.Errorf("Retrieved Connection %s does not match original Connection %s", retrieved_auth_remote.Connection, ipsec_auth_remote.Connection)
	}
	if !sliceEqual(retrieved_auth_remote.Certificates, ipsec_auth_remote.Certificates) {
		t.Errorf("Retrieved Certificates %v does not match original Certificates %v", retrieved_auth_remote.Certificates, ipsec_auth_remote.Certificates)
	}
	if !sliceEqual(retrieved_auth_remote.PublicKeys, ipsec_auth_remote.PublicKeys) {
		t.Errorf("Retrieved PublicKeys %v does not match original PublicKeys %v", retrieved_auth_remote.PublicKeys, ipsec_auth_remote.PublicKeys)
	}
	if retrieved_auth_remote.EAPId != ipsec_auth_remote.EAPId {
		t.Errorf("Retrieved EAPId %s does not match original EAPId %s", retrieved_auth_remote.EAPId, ipsec_auth_remote.EAPId)
	}

	ipsec_auth_remote.Description = "Updated Test IPsec Auth Remote"
	err = controller.UpdateIPsecAuthRemote(ctx, remote_auth_key, ipsec_auth_remote)
	if err != nil {
		t.Fatalf("Failed to update IPsec Auth Remote: %v", err)
	}
	t.Logf("Updated IPsec Auth Remote with ID: %s", remote_auth_key)

	err = controller.DeleteIPsecAuthRemote(ctx, remote_auth_key)
	if err != nil {
		t.Fatalf("Failed to delete IPsec Auth Remote: %v", err)
	}

	err = controller.DeleteIPsecConnection(ctx, conn_key)
	if err != nil {
		t.Fatalf("Failed to delete IPsec Connection: %v", err)
	}
	t.Logf("Deleted IPsec Connection with key: %s", conn_key)
}

// OPNsense ignores unknown keys on write, so a wrong wire name for the
// public keys (public_keys instead of pubkeys) only shows up with a real key pair.
func TestIPsecAuthPubkeys(t *testing.T) {
	c := newPoolTestController()
	ctx := context.Background()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	kp, err := c.AddIPsecKeyPair(ctx, &IPsecKeyPair{Name: "test-auth-pubkeys", KeyType: "ecdsa", PublicKey: pub})
	if err != nil {
		t.Fatalf("AddIPsecKeyPair: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteIPsecKeyPair(ctx, kp) })

	conn := addTestConnection(t, c, "test-auth-pubkeys")

	keys := api.SelectedMapList{kp}
	local, err := c.AddIPsecAuthLocal(ctx, &IPsecAuthLocal{Enabled: "1", Connection: api.SelectedMap(conn), Round: "0",
		Authentication: "pubkey", PublicKeys: keys})
	if err != nil {
		t.Fatalf("AddIPsecAuthLocal: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteIPsecAuthLocal(ctx, local) })
	if got, err := c.GetIPsecAuthLocal(ctx, local); err != nil || !sliceEqual(got.PublicKeys, keys) {
		t.Fatalf("GetIPsecAuthLocal = %+v, %v; want PublicKeys %v", got, err, keys)
	}

	remote, err := c.AddIPsecAuthRemote(ctx, &IPsecAuthRemote{Enabled: "1", Connection: api.SelectedMap(conn), Round: "0",
		Authentication: "pubkey", PublicKeys: keys})
	if err != nil {
		t.Fatalf("AddIPsecAuthRemote: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteIPsecAuthRemote(ctx, remote) })
	if got, err := c.GetIPsecAuthRemote(ctx, remote); err != nil || !sliceEqual(got.PublicKeys, keys) {
		t.Fatalf("GetIPsecAuthRemote = %+v, %v; want PublicKeys %v", got, err, keys)
	}
}

// addTestConnection adds a disabled connection that is deleted when the test ends.
func addTestConnection(t *testing.T, c *Controller, desc string) string {
	t.Helper()
	ctx := context.Background()
	conn, err := c.AddIPsecConnection(ctx, &IPsecConnection{Enabled: "0", Proposals: api.SelectedMapList{"default"},
		Unique: "no", Aggressive: "0", Version: "2", Mobike: "1", UDPEncapsulation: "0", SendCertificateRequest: "1",
		LocalAddresses: api.SelectedMapList{"192.0.2.1"}, RemoteAddresses: api.SelectedMapList{"198.51.100.1"},
		Description: desc})
	if err != nil {
		t.Fatalf("AddIPsecConnection: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteIPsecConnection(ctx, conn) })
	return conn
}

// Groups and CA certificates are pointers: nil leaves the stored value alone,
// an empty list clears it.
func TestIPsecAuthRemoteGroupsCACerts(t *testing.T) {
	c := newPoolTestController()
	ctx := context.Background()

	tc := trust.Controller{Api: c.Api}
	caID, err := tc.AddCa(ctx, &trust.Ca{Description: "test-auth-remote-ca", Action: "internal", KeyType: "2048",
		Digest: "sha256", Lifetime: "365", Country: "US", CommonName: "test-auth-remote-ca"})
	if err != nil {
		t.Fatalf("AddCa: %v", err)
	}
	t.Cleanup(func() { _ = tc.DeleteCa(ctx, caID) })
	ca, err := tc.GetCa(ctx, caID)
	if err != nil {
		t.Fatalf("GetCa: %v", err)
	}

	conn := addTestConnection(t, c, "test-auth-remote-groups")
	groups, cacerts := api.SelectedMapList{"1999"}, api.SelectedMapList{ca.RefId} // 1999 = admins
	remote := &IPsecAuthRemote{Enabled: "1", Connection: api.SelectedMap(conn), Round: "0", Authentication: "eap-radius",
		Groups: &groups, CACertificates: &cacerts, Description: "before"}
	id, err := c.AddIPsecAuthRemote(ctx, remote)
	if err != nil {
		t.Fatalf("AddIPsecAuthRemote: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteIPsecAuthRemote(ctx, id) })

	check := func(step string, wantGroups, wantCACerts api.SelectedMapList, wantDesc string) {
		t.Helper()
		got, err := c.GetIPsecAuthRemote(ctx, id)
		if err != nil || got.Groups == nil || got.CACertificates == nil {
			t.Fatalf("%s: GetIPsecAuthRemote = %+v, %v", step, got, err)
		}
		if !sliceEqual(*got.Groups, wantGroups) || !sliceEqual(*got.CACertificates, wantCACerts) || got.Description != wantDesc {
			t.Fatalf("%s: groups %v, cacerts %v, description %q; want %v, %v, %q",
				step, *got.Groups, *got.CACertificates, got.Description, wantGroups, wantCACerts, wantDesc)
		}
	}
	check("add", groups, cacerts, "before")

	remote.Groups, remote.CACertificates, remote.Description = nil, nil, "nil keeps"
	if err := c.UpdateIPsecAuthRemote(ctx, id, remote); err != nil {
		t.Fatalf("UpdateIPsecAuthRemote (nil): %v", err)
	}
	check("update with nil", groups, cacerts, "nil keeps")

	empty := api.SelectedMapList{}
	remote.Groups, remote.CACertificates, remote.Description = &empty, &empty, "cleared"
	if err := c.UpdateIPsecAuthRemote(ctx, id, remote); err != nil {
		t.Fatalf("UpdateIPsecAuthRemote (clear): %v", err)
	}
	check("update with empty lists", empty, empty, "cleared")
}
