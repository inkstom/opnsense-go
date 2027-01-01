package ids

import (
	"context"
	"errors"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/errs"
)

// OPNsense doesn't check that the SID belongs to an installed rule, so this
// runs without downloaded rules.
func TestPolicyRule(t *testing.T) {
	c := testController()
	ctx := context.Background()

	rule := &PolicyRule{SID: "4294967000", Enabled: "0", Action: "drop"}
	id, err := c.AddPolicyRule(ctx, rule)
	if err != nil {
		t.Fatalf("AddPolicyRule: %v", err)
	}
	t.Cleanup(func() { _ = c.DeletePolicyRule(ctx, id) })

	got, err := c.GetPolicyRule(ctx, id)
	if err != nil || *got != *rule {
		t.Fatalf("GetPolicyRule = %+v, %v, want %+v", got, err, rule)
	}

	rule.SID = "4294967001"
	rule.Enabled = "1"
	rule.Action = "alert"
	if err := c.UpdatePolicyRule(ctx, id, rule); err != nil {
		t.Fatalf("UpdatePolicyRule: %v", err)
	}
	if got, err = c.GetPolicyRule(ctx, id); err != nil || *got != *rule {
		t.Fatalf("GetPolicyRule after update = %+v, %v", got, err)
	}

	if err := c.DeletePolicyRule(ctx, id); err != nil {
		t.Fatalf("DeletePolicyRule: %v", err)
	}
	if _, err := c.GetPolicyRule(ctx, id); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("GetPolicyRule after delete error = %v, want ErrNotFound", err)
	}
}
