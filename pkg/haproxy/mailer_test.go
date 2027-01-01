package haproxy

import (
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestHAProxyMailer(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddMailer, c.GetMailer, c.UpdateMailer, c.DeleteMailer,
		&Mailer{Enabled: "1", Name: "ogo-test-mailer", Mailservers: api.SelectedMapList{"192.0.2.25:25"}, Sender: "haproxy@example.com", Recipient: "admin@example.com", Loglevel: "alert", Timeout: "30"},
		&Mailer{Enabled: "0", Name: "ogo-test-mailer2", Description: "test", Mailservers: api.SelectedMapList{"192.0.2.25:25", "192.0.2.26:587"}, Sender: "lb@example.com", Recipient: "ops@example.com", Loglevel: "info", Timeout: "60", Hostname: "lb.example.com"},
	)
}
