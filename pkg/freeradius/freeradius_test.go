package freeradius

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
		t.Skip("os-freeradius plugin not installed")
	}
}

// settingsRoundTrip sets want, reads it back and restores the original. It
// doesn't reconfigure, so radiusd is never started.
func settingsRoundTrip[K any](t *testing.T, get func() (*K, error), set func(*K) (*api.ActionResult, error), want K) {
	t.Helper()
	orig, err := get()
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := set(orig); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()
	if res, err := set(&want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := get()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("read back %+v, want %+v", *got, want)
	}
}

func TestGeneral(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	get := func() (*General, error) {
		r, err := c.GeneralGet(ctx)
		if err != nil {
			return nil, err
		}
		return &r.General, nil
	}
	set := func(s *General) (*api.ActionResult, error) { return c.GeneralSet(ctx, s) }
	orig, err := get()
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	want := *orig
	want.VlanAssign, want.LdapEnabled, want.Wispr, want.SessionLimit = "1", "1", "1", "1"
	want.FallbackVlanEnabled, want.FallbackVlanID = "1", "99"
	want.FallbackTunnelPassword = "tfacc-tunnel"
	want.LogDestination = "syslog"
	want.LogAuthBadPass = "1"
	want.MysqlServer, want.MysqlPort, want.MysqlPassword = "192.0.2.5", "3307", "tfacc-mysql"
	settingsRoundTrip(t, get, set, want)
}

func TestEap(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	get := func() (*Eap, error) {
		r, err := c.EapGet(ctx)
		if err != nil {
			return nil, err
		}
		return &r.Eap, nil
	}
	set := func(s *Eap) (*api.ActionResult, error) { return c.EapSet(ctx, s) }
	orig, err := get()
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	want := *orig
	want.DefaultEAPType, want.EllipticCurve = "peap", "secp384r1"
	want.EnablePwd, want.PwdServerID = "1", "tfacc@example.com"
	want.TLSMinVersion, want.TLSMaxVersion = "1.2", "1.3"
	settingsRoundTrip(t, get, set, want)
}

func TestLdap(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	get := func() (*Ldap, error) {
		r, err := c.LdapGet(ctx)
		if err != nil {
			return nil, err
		}
		return &r.Ldap, nil
	}
	set := func(s *Ldap) (*api.ActionResult, error) { return c.LdapSet(ctx, s) }
	orig, err := get()
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	want := *orig
	want.Protocol, want.Server, want.ServerPort = "LDAP", "192.0.2.20", "389"
	want.Identity, want.Password, want.BaseDN = "cn=tfacc,dc=example,dc=com", "tfacc-bind", "dc=example,dc=com"
	want.GroupMembershipMode = "filter"
	settingsRoundTrip(t, get, set, want)
}

// crud creates r, checks the read-back, updates it with mutate, checks again,
// deletes it and checks it is gone.
func crud[K any](t *testing.T, create func(*K) (string, error), get func(string) (*K, error),
	update func(string, *K) error, del func(string) error, r *K, mutate func(*K)) {
	t.Helper()
	id, err := create(r)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if id == "" {
		t.Fatal("create returned no UUID")
	}
	deleted := false
	defer func() {
		if !deleted {
			_ = del(id)
		}
	}()
	got, err := get(id)
	if err != nil || !reflect.DeepEqual(got, r) {
		t.Fatalf("get: %+v, %v; want %+v", got, err, r)
	}
	mutate(r)
	if err := update(id, r); err != nil {
		t.Fatal(err)
	}
	if got, err = get(id); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatalf("get after update: %+v, %v; want %+v", got, err, r)
	}
	if err := del(id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	var nf *errs.NotFoundError
	if _, err := get(id); !errors.As(err, &nf) {
		t.Fatalf("get after delete: %v, want not found", err)
	}
}

func TestUser(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	u := &User{
		Enabled: "0", Username: "tfacc-user", Password: "tfacc-pass1", PasswordEncryption: "Cleartext-Password",
		Description: "tfacc", IP: "192.0.2.30", Subnet: "255.255.255.0", Route: api.SelectedMapList{"198.51.100.0/24"},
		IP6: "2001:db8::30", Vlan: "30", LoginTime: "Wk0800-1800", SimUse: "2",
		ServiceType: api.SelectedMapList{"2", "8"}, TunnelPassword: "tfacc-tun",
	}
	crud(t, func(r *User) (string, error) { return c.CreateUser(ctx, r) },
		func(id string) (*User, error) { return c.GetUser(ctx, id) },
		func(id string, r *User) error { return c.UpdateUser(ctx, id, r) },
		func(id string) error { return c.DeleteUser(ctx, id) },
		u, func(r *User) { r.Password, r.Vlan, r.Route = "tfacc-pass2", "31", nil })
}

func TestClient(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *Client) (string, error) { return c.CreateClient(ctx, r) },
		func(id string) (*Client, error) { return c.GetClient(ctx, id) },
		func(id string, r *Client) error { return c.UpdateClient(ctx, id, r) },
		func(id string) error { return c.DeleteClient(ctx, id) },
		&Client{Enabled: "0", Name: "tfacc-client", Secret: "tfacc-secret", IP: "192.0.2.0/24", RequireMA: "1"},
		func(r *Client) { r.IP, r.RequireMA = "192.0.2.10", "0" })
}

func TestAvpair(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *Avpair) (string, error) { return c.AddAvpair(ctx, r) },
		func(id string) (*Avpair, error) { return c.GetAvpair(ctx, id) },
		func(id string, r *Avpair) error { return c.UpdateAvpair(ctx, id, r) },
		func(id string) error { return c.DeleteAvpair(ctx, id) },
		&Avpair{Enabled: "0", Name: "Reply-Message", Operator: "=", Value: "tfacc"},
		func(r *Avpair) { r.Operator, r.Value = "+=", "tfacc-2" })
}

func TestDhcp(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *Dhcp) (string, error) { return c.AddDhcp(ctx, r) },
		func(id string) (*Dhcp, error) { return c.GetDhcp(ctx, id) },
		func(id string, r *Dhcp) error { return c.UpdateDhcp(ctx, id, r) },
		func(id string) error { return c.DeleteDhcp(ctx, id) },
		&Dhcp{Enabled: "0", DNS: api.SelectedMapList{"192.0.2.53"}, Netmask: "255.255.255.0", GatewayIP: "192.0.2.1"},
		func(r *Dhcp) { r.DNS = api.SelectedMapList{"192.0.2.53", "192.0.2.54"} })
}

func TestLease(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *Lease) (string, error) { return c.AddLease(ctx, r) },
		func(id string) (*Lease, error) { return c.GetLease(ctx, id) },
		func(id string, r *Lease) error { return c.UpdateLease(ctx, id, r) },
		func(id string) error { return c.DeleteLease(ctx, id) },
		&Lease{Enabled: "0", MAC: "02:00:00:00:00:01", IP: "192.0.2.40"},
		func(r *Lease) { r.IP = "192.0.2.41" })
}

func TestLdapGroup(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *LdapGroup) (string, error) { return c.CreateLdapGroup(ctx, r) },
		func(id string) (*LdapGroup, error) { return c.GetLdapGroup(ctx, id) },
		func(id string, r *LdapGroup) error { return c.UpdateLdapGroup(ctx, id, r) },
		func(id string) error { return c.DeleteLdapGroup(ctx, id) },
		&LdapGroup{Enabled: "0", LdapGroupName: "tfacc-group", Vlan: "40"},
		func(r *LdapGroup) { r.Vlan = "" })
}

func TestHomeServer(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *HomeServer) (string, error) { return c.CreateHomeServer(ctx, r) },
		func(id string) (*HomeServer, error) { return c.GetHomeServer(ctx, id) },
		func(id string, r *HomeServer) error { return c.UpdateHomeServer(ctx, id, r) },
		func(id string) error { return c.DeleteHomeServer(ctx, id) },
		&HomeServer{
			Enabled: "0", Name: "tfacc-hs", Type: "auth", AddressType: "ipv4", IPAddr: "192.0.2.50", IPAddr6: "::1",
			VirtualServer: "foo", Port: "1812", Proto: "udp", Secret: "tfacc-hs-secret", ResponseWindow: "20",
			NoResponseFail: "0", ZombiePeriod: "40", ReviveInterval: "120", StatusCheck: "status-server",
			CheckInterval: "30", NumAnswersAlive: "3", MaxOutstanding: "65536", LimitMaxConnections: "16",
			LimitMaxRequests: "0", LimitLifetime: "0", LimitIdleTimeout: "0",
		},
		func(r *HomeServer) { r.Type, r.Port, r.Proto = "authacct", "11812", "tcp" })
}

func TestHomeServerPool(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *HomeServerPool) (string, error) { return c.CreateHomeServerPool(ctx, r) },
		func(id string) (*HomeServerPool, error) { return c.GetHomeServerPool(ctx, id) },
		func(id string, r *HomeServerPool) error { return c.UpdateHomeServerPool(ctx, id, r) },
		func(id string) error { return c.DeleteHomeServerPool(ctx, id) },
		&HomeServerPool{Enabled: "0", Name: "tfacc-pool", Type: "load-balance", HomeServers: api.SelectedMapList{"tfacc-hs"}},
		func(r *HomeServerPool) { r.Type, r.Fallback = "fail-over", "tfacc-fallback" })
}

func TestRealm(t *testing.T) {
	c := testController(t)
	ctx := context.Background()
	crud(t, func(r *Realm) (string, error) { return c.CreateRealm(ctx, r) },
		func(id string) (*Realm, error) { return c.GetRealm(ctx, id) },
		func(id string, r *Realm) error { return c.UpdateRealm(ctx, id, r) },
		func(id string) error { return c.DeleteRealm(ctx, id) },
		&Realm{Enabled: "0", Name: "tfacc.example.com", AuthPool: "tfacc-pool", NoStrip: "0"},
		func(r *Realm) { r.AcctPool, r.NoStrip = "tfacc-pool", "1" })
}
