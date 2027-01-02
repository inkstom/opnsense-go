package postfix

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
		t.Skip("os-postfix plugin not installed")
	}
}

// TestGeneral sets every field, reads them back and restores the original
// settings. It does not reconfigure, and postfix stays disabled.
func TestGeneral(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.GeneralGet(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.GeneralSet(ctx, &orig.General); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := General{
		Enabled:                      "0",
		MyHostname:                   "mail.tfacc.example.com",
		MyDomain:                     "tfacc.example.com",
		MyOrigin:                     "tfacc.example.com",
		InetInterfaces:               "127.0.0.1",
		InetPort:                     "2525",
		IPVersion:                    "ipv4",
		BindAddress:                  "192.0.2.25",
		BindAddress6:                 "2001:db8::25",
		MyNetworks:                   api.SelectedMapList{"127.0.0.0/8", "192.0.2.0/24"},
		Banner:                       "tfacc ESMTP",
		MessageSizeLimit:             "1024000",
		MasqueradeDomains:            api.SelectedMapList{"tfacc.example.com"},
		TLSServerCompatibility:       "modern",
		TLSClientCompatibility:       "old",
		TLSWrapperMode:               "1",
		Certificate:                  "",
		CA:                           "",
		SMTPClientSecurity:           "encrypt",
		Relayhost:                    "",
		SMTPAuthEnabled:              "1",
		SMTPAuthUser:                 "tfacc",
		SMTPAuthPassword:             "tfacc-secret",
		EnforceRecipientCheck:        "1",
		ExtensiveHELORestrictions:    "1",
		ExtensiveSenderRestrictions:  "1",
		RejectUnknownClientHostname:  "1",
		RejectNonFQDNHELOHostname:    "1",
		RejectInvalidHELOHostname:    "1",
		RejectUnknownHELOHostname:    "1",
		RejectUnauthPipelining:       "0",
		RejectUnknownSenderDomain:    "0",
		RejectUnknownRecipientDomain: "0",
		RejectNonFQDNSender:          "0",
		RejectNonFQDNRecipient:       "0",
		PermitSASLAuthenticated:      "0",
		PermitTLSClientCerts:         "0",
		PermitMyNetworks:             "0",
		RejectUnauthDestination:      "0",
		RejectUnverifiedRecipient:    "1",
		DelayWarningTime:             "4",
	}
	if res, err := c.GeneralSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.GeneralGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.General, want) {
		t.Fatalf("read back %+v, want %+v", got.General, want)
	}
}

func TestAntispam(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.AntispamGet(ctx)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.AntispamSet(ctx, &orig.Antispam); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := Antispam{EnableRspamd: "1", DefaultAction: "tempfail"}
	if res, err := c.AntispamSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.AntispamGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Antispam, want) {
		t.Fatalf("read back %+v, want %+v", got.Antispam, want)
	}
}

// crud runs add, get, update, get, delete and a not-found get for one object type.
func crud[T any](t *testing.T, v *T, change func(*T),
	add func(context.Context, *T) (string, error),
	get func(context.Context, string) (*T, error),
	update func(context.Context, string, *T) error,
	del func(context.Context, string) error,
) {
	t.Helper()
	ctx := context.Background()
	id, err := add(ctx, v)
	skipIfAbsent(t, err)
	if err != nil {
		t.Fatal(err)
	}
	deleted := false
	defer func() {
		if !deleted {
			_ = del(ctx, id)
		}
	}()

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
	if err := del(ctx, id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	var nf *errs.NotFoundError
	if _, err := get(ctx, id); !errors.As(err, &nf) {
		t.Fatalf("get after delete: %v, want not found", err)
	}
}

func TestDomain(t *testing.T) {
	c := testController(t)
	crud(t, &Domain{Enabled: "0", DomainName: "tfacc.example.com", Destination: "[192.0.2.25]"},
		func(v *Domain) { v.Enabled, v.Destination = "1", "192.0.2.26:2525" },
		c.AddDomain, c.GetDomain, c.UpdateDomain, c.DeleteDomain)
}

func TestRecipient(t *testing.T) {
	c := testController(t)
	crud(t, &Recipient{Enabled: "0", Address: "user@tfacc.example.com", Action: "OK"},
		func(v *Recipient) { v.Enabled, v.Action = "1", "REJECT" },
		c.AddRecipient, c.GetRecipient, c.UpdateRecipient, c.DeleteRecipient)
}

func TestRecipientBcc(t *testing.T) {
	c := testController(t)
	crud(t, &RecipientBcc{Enabled: "0", From: "user@tfacc.example.com", To: api.SelectedMapList{"bcc@tfacc.example.com"}},
		func(v *RecipientBcc) { v.To = api.SelectedMapList{"a@tfacc.example.com", "b@tfacc.example.com"} },
		c.AddRecipientBcc, c.GetRecipientBcc, c.UpdateRecipientBcc, c.DeleteRecipientBcc)
}

func TestSender(t *testing.T) {
	c := testController(t)
	crud(t, &Sender{Enabled: "0", Address: "spam@tfacc.example.com", Action: "REJECT"},
		func(v *Sender) { v.Enabled, v.Action = "1", "OK" },
		c.AddSender, c.GetSender, c.UpdateSender, c.DeleteSender)
}

func TestSenderBcc(t *testing.T) {
	c := testController(t)
	crud(t, &SenderBcc{Enabled: "0", From: "user@tfacc.example.com", To: api.SelectedMapList{"bcc@tfacc.example.com"}},
		func(v *SenderBcc) { v.Enabled, v.From = "1", "other@tfacc.example.com" },
		c.AddSenderBcc, c.GetSenderBcc, c.UpdateSenderBcc, c.DeleteSenderBcc)
}

func TestSenderCanonical(t *testing.T) {
	c := testController(t)
	crud(t, &SenderCanonical{Enabled: "0", From: "root@tfacc.example.com", To: api.SelectedMapList{"admin@tfacc.example.com"}},
		func(v *SenderCanonical) { v.To = api.SelectedMapList{"ops@tfacc.example.com"} },
		c.AddSenderCanonical, c.GetSenderCanonical, c.UpdateSenderCanonical, c.DeleteSenderCanonical)
}

func TestAddress(t *testing.T) {
	c := testController(t)
	crud(t, &Address{Enabled: "0", From: "alias@tfacc.example.com", To: api.SelectedMapList{"user@tfacc.example.com"}},
		func(v *Address) {
			v.Enabled, v.To = "1", api.SelectedMapList{"a@tfacc.example.com", "b@tfacc.example.com"}
		},
		c.AddAddress, c.GetAddress, c.UpdateAddress, c.DeleteAddress)
}

func TestHeaderCheck(t *testing.T) {
	c := testController(t)
	crud(t, &HeaderCheck{Enabled: "0", Expression: "/^Subject: tfacc/ REJECT", Filter: "WHILE_RECEIVING"},
		func(v *HeaderCheck) { v.Enabled, v.Filter = "1", "WHILE_DELIVERING" },
		c.AddHeaderCheck, c.GetHeaderCheck, c.UpdateHeaderCheck, c.DeleteHeaderCheck)
}
