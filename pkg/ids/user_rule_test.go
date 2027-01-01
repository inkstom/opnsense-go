package ids

import (
	"context"
	"errors"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/errs"
)

func TestUserRule(t *testing.T) {
	c := testController()
	ctx := context.Background()

	rule := &UserRule{
		Enabled:     "1",
		Source:      "192.0.2.10",
		Destination: "198.51.100.0/24",
		Fingerprint: "B5:E1:B3:70:5E:7C:FF:EB:92:C4:29:E5:5B:AC:2F:AE:70:17:E9:9E",
		Description: "tfacc-user-rule",
		Action:      "drop",
		Bypass:      "1",
	}
	id, err := c.AddUserRule(ctx, rule)
	if err != nil {
		t.Fatalf("AddUserRule: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteUserRule(ctx, id) })

	got, err := c.GetUserRule(ctx, id)
	if err != nil {
		t.Fatalf("GetUserRule: %v", err)
	}
	if *got != *rule {
		t.Fatalf("GetUserRule = %+v, want %+v", got, rule)
	}

	rule.Enabled = "0"
	rule.Source = ""
	rule.Destination = ""
	rule.Fingerprint = ""
	rule.Action = "alert"
	rule.Bypass = "0"
	if err := c.UpdateUserRule(ctx, id, rule); err != nil {
		t.Fatalf("UpdateUserRule: %v", err)
	}
	if got, err = c.GetUserRule(ctx, id); err != nil || *got != *rule {
		t.Fatalf("GetUserRule after update = %+v, %v", got, err)
	}

	if err := c.DeleteUserRule(ctx, id); err != nil {
		t.Fatalf("DeleteUserRule: %v", err)
	}
	if _, err := c.GetUserRule(ctx, id); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("GetUserRule after delete error = %v, want ErrNotFound", err)
	}
}
