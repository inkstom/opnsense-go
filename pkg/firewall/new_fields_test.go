package firewall

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func newTestController() *Controller {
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

func ptr[T any](v T) *T { return &v }

func deref[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// The filter rule fields added after the original struct are pointers (or
// omitempty): a caller that leaves them unset must not clear them.
// received-on (26.7.3), max-pkt-rate (26.7.2) and audit (26.7.4) are only
// checked when the firewall returns them.
func TestFilterNewFields(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	rule := &Filter{
		Enabled:              "0",
		Sequence:             "1",
		NoXMLRPCSync:         "0",
		InvertInterface:      "0",
		Quick:                "1",
		AllowOptions:         "0",
		SourceInvert:         "0",
		DestinationInvert:    "0",
		Log:                  "0",
		NoPfsync:             "0",
		DisableReplyTo:       "0",
		Description:          "new fields test",
		Interface:            api.SelectedMapList{"wan"},
		Action:               api.SelectedMap("pass"),
		Direction:            api.SelectedMap("out"),
		IPProtocol:           api.SelectedMap("inet6"),
		Protocol:             api.SelectedMap("ipv6-icmp"),
		SourceNet:            "2001:db8::/64",
		DestinationNet:       "2001:db8:1::/64",
		StateType:            api.SelectedMap("keep"),
		ICMP6Type:            ptr(api.SelectedMapList{"128", "129"}),
		DivertTo:             ptr(api.SelectedMap("8000")),
		UDPFirstTimeout:      ptr("11"),
		UDPSingleTimeout:     ptr("12"),
		UDPMultipleTimeout:   ptr("13"),
		MaxPacketRateCount:   ptr("100"),
		MaxPacketRateSeconds: ptr("10"),
		ReceivedOn:           ptr(api.SelectedMapList{"wan"}),
		ReceivedOnInvert:     "1",
		Audit:                &Audit{UserData: AuditUserData{Note: "why"}},
	}
	id, err := c.AddFilter(ctx, rule)
	if err != nil {
		t.Fatalf("AddFilter: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteFilter(ctx, id) })

	check := func(step string, want map[string]any) {
		t.Helper()
		f, err := c.GetFilter(ctx, id)
		if err != nil {
			t.Fatalf("%s: GetFilter: %v", step, err)
		}
		got := map[string]any{
			"icmp6type":    deref(f.ICMP6Type),
			"divert-to":    deref(f.DivertTo),
			"udp-first":    deref(f.UDPFirstTimeout),
			"udp-single":   deref(f.UDPSingleTimeout),
			"udp-multiple": deref(f.UDPMultipleTimeout),
		}
		if f.MaxPacketRateCount != nil {
			got["max-pkt-rate-number"] = *f.MaxPacketRateCount
			got["max-pkt-rate-seconds"] = deref(f.MaxPacketRateSeconds)
		} else {
			t.Logf("%s: max-pkt-rate not returned (OPNsense < 26.7.2)", step)
		}
		if f.ReceivedOn != nil {
			got["received-on"] = *f.ReceivedOn
			got["received-on-not"] = f.ReceivedOnInvert
		} else {
			t.Logf("%s: received-on not returned (OPNsense < 26.7.3)", step)
		}
		if f.Audit != nil {
			got["note"] = f.Audit.UserData.Note
		} else {
			t.Logf("%s: audit not returned (OPNsense < 26.7.4)", step)
		}
		for k, w := range want {
			if g, ok := got[k]; ok && !reflect.DeepEqual(g, w) {
				t.Errorf("%s: %s = %#v, want %#v", step, k, g, w)
			}
		}
	}
	set := map[string]any{
		"icmp6type": api.SelectedMapList{"128", "129"}, "divert-to": api.SelectedMap("8000"),
		"udp-first": "11", "udp-single": "12", "udp-multiple": "13",
		"max-pkt-rate-number": "100", "max-pkt-rate-seconds": "10",
		"received-on": api.SelectedMapList{"wan"}, "received-on-not": "1", "note": "why",
	}
	check("create", set)

	unset := *rule
	unset.ICMP6Type, unset.DivertTo, unset.ReceivedOn, unset.Audit = nil, nil, nil, nil
	unset.UDPFirstTimeout, unset.UDPSingleTimeout, unset.UDPMultipleTimeout = nil, nil, nil
	unset.MaxPacketRateCount, unset.MaxPacketRateSeconds, unset.ReceivedOnInvert = nil, nil, ""
	unset.Description = "new fields test unset"
	if err := c.UpdateFilter(ctx, id, &unset); err != nil {
		t.Fatalf("UpdateFilter (unset): %v", err)
	}
	check("update with fields unset", set)

	clear := unset
	clear.ICMP6Type, clear.DivertTo, clear.ReceivedOn = ptr(api.SelectedMapList{}), ptr(api.SelectedMap("")), ptr(api.SelectedMapList{})
	clear.UDPFirstTimeout, clear.UDPSingleTimeout, clear.UDPMultipleTimeout = ptr(""), ptr(""), ptr("")
	clear.MaxPacketRateCount, clear.MaxPacketRateSeconds, clear.ReceivedOnInvert = ptr(""), ptr(""), "0"
	clear.Audit = &Audit{}
	if err := c.UpdateFilter(ctx, id, &clear); err != nil {
		t.Fatalf("UpdateFilter (clear): %v", err)
	}
	check("clear", map[string]any{
		"icmp6type": api.SelectedMapList(nil), "divert-to": api.SelectedMap(""),
		"udp-first": "", "udp-single": "", "udp-multiple": "",
		"max-pkt-rate-number": "", "max-pkt-rate-seconds": "",
		"received-on": api.SelectedMapList(nil), "received-on-not": "0", "note": "",
	})
}

func TestNatPortForwardPassAndAudit(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	rule := &NatPortForward{
		Disabled:    "1",
		Sequence:    "1",
		Interface:   api.SelectedMapList{"wan"},
		IPProtocol:  api.SelectedMap("inet"),
		Protocol:    api.SelectedMap("tcp"),
		Destination: NatPortForwardLocation{Network: "198.51.100.20", Port: "8080"},
		Target:      "192.0.2.20",
		TargetPort:  "80",
		Description: "pass and audit test",
		Pass:        ptr(api.SelectedMap("rule")),
		Audit:       &Audit{UserData: AuditUserData{Note: "why"}},
	}
	id, err := c.AddNatPortForward(ctx, rule)
	if err != nil {
		t.Fatalf("AddNatPortForward: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteNatPortForward(ctx, id) })

	check := func(step, pass, note string) {
		t.Helper()
		r, err := c.GetNatPortForward(ctx, id)
		if err != nil {
			t.Fatalf("%s: GetNatPortForward: %v", step, err)
		}
		if r.Pass == nil || string(*r.Pass) != pass {
			t.Errorf("%s: pass = %v, want %q", step, deref(r.Pass), pass)
		}
		if r.Audit == nil {
			t.Logf("%s: audit not returned (OPNsense < 26.7.4)", step)
		} else if r.Audit.UserData.Note != note {
			t.Errorf("%s: note = %q, want %q", step, r.Audit.UserData.Note, note)
		}
	}
	check("create", "rule", "why")

	rule.Pass, rule.Audit = nil, nil
	if err := c.UpdateNatPortForward(ctx, id, rule); err != nil {
		t.Fatalf("UpdateNatPortForward (unset): %v", err)
	}
	check("update with fields unset", "rule", "why")

	rule.Pass, rule.Audit = ptr(api.SelectedMap("")), &Audit{}
	if err := c.UpdateNatPortForward(ctx, id, rule); err != nil {
		t.Fatalf("UpdateNatPortForward (clear): %v", err)
	}
	check("clear", "", "")
}

// audit (26.7.4+) on source NAT, one-to-one NAT and NPTv6 rules.
func TestRuleAuditNote(t *testing.T) {
	c := newTestController()
	ctx := context.Background()
	type rule struct {
		add    func(*Audit) (string, error)
		update func(string, *Audit) error
		get    func(string) (*Audit, error)
		del    func(string) error
	}
	rules := map[string]rule{
		"source_nat": {
			add: func(a *Audit) (string, error) {
				return c.AddNAT(ctx, &NAT{Enabled: "0", DisableNAT: "0", Sequence: "1", Interface: "wan", IPProtocol: "inet", Protocol: "any", SourceNet: "192.0.2.0/24",
					SourceInvert: "0", DestinationNet: "any", DestinationInvert: "0", Log: "0", Target: "198.51.100.30", Description: "audit test", Audit: a})
			},
			update: func(id string, a *Audit) error {
				return c.UpdateNAT(ctx, id, &NAT{Enabled: "0", DisableNAT: "0", Sequence: "1", Interface: "wan", IPProtocol: "inet", Protocol: "any", SourceNet: "192.0.2.0/24",
					SourceInvert: "0", DestinationNet: "any", DestinationInvert: "0", Log: "0", Target: "198.51.100.30", Description: "audit test", Audit: a})
			},
			get: func(id string) (*Audit, error) {
				r, err := c.GetNAT(ctx, id)
				return auditOf(r, err, func() *Audit { return r.Audit })
			},
			del: func(id string) error { return c.DeleteNAT(ctx, id) },
		},
		"one_to_one": {
			add: func(a *Audit) (string, error) {
				return c.AddNatOneToOne(ctx, &NatOneToOne{Enabled: "0", Log: "0", Sequence: "1", Interface: "wan", Type: "binat", SourceNet: "192.0.2.40",
					SourceInvert: "0", DestinationNet: "any", DestinationInvert: "0", ExternalNet: "198.51.100.40", Description: "audit test", Audit: a})
			},
			update: func(id string, a *Audit) error {
				return c.UpdateNatOneToOne(ctx, id, &NatOneToOne{Enabled: "0", Log: "0", Sequence: "1", Interface: "wan", Type: "binat", SourceNet: "192.0.2.40",
					SourceInvert: "0", DestinationNet: "any", DestinationInvert: "0", ExternalNet: "198.51.100.40", Description: "audit test", Audit: a})
			},
			get: func(id string) (*Audit, error) {
				r, err := c.GetNatOneToOne(ctx, id)
				return auditOf(r, err, func() *Audit { return r.Audit })
			},
			del: func(id string) error { return c.DeleteNatOneToOne(ctx, id) },
		},
		"npt": {
			add: func(a *Audit) (string, error) {
				return c.AddNPT(ctx, &NPT{Enabled: "0", Log: "0", Sequence: "1", Interface: "wan", SourceNet: "fd00:3::/64",
					DestinationNet: "2001:db8:5::/64", Description: "audit test", Audit: a})
			},
			update: func(id string, a *Audit) error {
				return c.UpdateNPT(ctx, id, &NPT{Enabled: "0", Log: "0", Sequence: "1", Interface: "wan", SourceNet: "fd00:3::/64",
					DestinationNet: "2001:db8:5::/64", Description: "audit test", Audit: a})
			},
			get: func(id string) (*Audit, error) {
				r, err := c.GetNPT(ctx, id)
				return auditOf(r, err, func() *Audit { return r.Audit })
			},
			del: func(id string) error { return c.DeleteNPT(ctx, id) },
		},
	}
	for name, r := range rules {
		t.Run(name, func(t *testing.T) {
			id, err := r.add(&Audit{UserData: AuditUserData{Note: "why"}})
			if err != nil {
				t.Fatalf("add: %v", err)
			}
			t.Cleanup(func() { _ = r.del(id) })
			expect := func(step, want string) {
				t.Helper()
				a, err := r.get(id)
				if err != nil {
					t.Fatalf("%s: get: %v", step, err)
				}
				if a == nil {
					t.Skip("audit not returned (OPNsense < 26.7.4)")
				}
				if got := a.UserData.Note; got != want {
					t.Errorf("%s: note = %q, want %q", step, got, want)
				}
			}
			expect("create", "why")
			if err := r.update(id, nil); err != nil {
				t.Fatalf("update (unset): %v", err)
			}
			expect("update with audit unset", "why")
			if err := r.update(id, &Audit{}); err != nil {
				t.Fatalf("update (clear): %v", err)
			}
			expect("clear", "")
		})
	}
}

func auditOf[T any](r *T, err error, f func() *Audit) (*Audit, error) {
	if err != nil {
		return nil, err
	}
	return f(), nil
}

func TestAliasURLAuthAndExpire(t *testing.T) {
	c := newTestController()
	ctx := context.Background()

	alias := &Alias{
		Enabled:     "1",
		Name:        "test_alias_urlauth",
		Type:        api.SelectedMap("urltable"),
		Content:     api.SelectedMapListNL{"http://127.0.0.1:1/list.txt"}, // refused at once; the VM has no internet
		UpdateFreq:  "1",
		Description: "url auth test",
		AuthType:    ptr(api.SelectedMap("Basic")),
		Username:    ptr("tfuser"),
		Password:    ptr("tfsecret"),
	}
	id, err := c.AddAlias(ctx, alias)
	if err != nil {
		t.Fatalf("AddAlias: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteAlias(ctx, id) })

	check := func(step, authType, user, pass string) {
		t.Helper()
		a, err := c.GetAlias(ctx, id)
		if err != nil {
			t.Fatalf("%s: GetAlias: %v", step, err)
		}
		if deref(a.AuthType) != api.SelectedMap(authType) || deref(a.Username) != user || deref(a.Password) != pass {
			t.Errorf("%s: authtype=%v username=%v password set=%v, want %q %q %v",
				step, deref(a.AuthType), deref(a.Username), deref(a.Password) == pass, authType, user, true)
		}
	}
	check("create", "Basic", "tfuser", "tfsecret")

	alias.AuthType, alias.Username, alias.Password = nil, nil, nil
	if err := c.UpdateAlias(ctx, id, alias); err != nil {
		t.Fatalf("UpdateAlias (unset): %v", err)
	}
	check("update with fields unset", "Basic", "tfuser", "tfsecret")

	alias.AuthType, alias.Username, alias.Password = ptr(api.SelectedMap("")), ptr(""), ptr("")
	if err := c.UpdateAlias(ctx, id, alias); err != nil {
		t.Fatalf("UpdateAlias (clear): %v", err)
	}
	check("clear", "", "", "")

	ext := &Alias{Enabled: "1", Name: "test_alias_expire", Type: api.SelectedMap("external"), Description: "expire test", Expire: ptr("3600")}
	extID, err := c.AddAlias(ctx, ext)
	if err != nil {
		t.Fatalf("AddAlias (external): %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteAlias(ctx, extID) })
	ext.Expire = nil
	if err := c.UpdateAlias(ctx, extID, ext); err != nil {
		t.Fatalf("UpdateAlias (external, unset): %v", err)
	}
	if a, err := c.GetAlias(ctx, extID); err != nil || deref(a.Expire) != "3600" {
		t.Fatalf("external expire after unset update = %v, err %v; want 3600", deref(a.Expire), err)
	}
}
