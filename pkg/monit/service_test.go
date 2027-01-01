package monit

import (
	"context"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestService(t *testing.T) {
	controller := newController()
	ctx := context.Background()

	service := &Service{
		Enabled:      "1",
		Name:         "test-service",
		Description:  "test-service-description",
		Type:         api.SelectedMap("process"),
		Pidfile:      "/var/run/test.pid",
		Timeout:      "300",
		Starttimeout: "30",
		// invertpolltime needs OPNsense 26.7.11; older versions don't return it.
		Polltime:       "* 8-19 * * 1-5",
		InvertPolltime: "1",
	}

	id, err := controller.AddService(ctx, service)
	if err != nil {
		t.Fatalf("AddService failed: %v", err)
	}
	t.Logf("AddService: uuid=%s", id)

	got, err := controller.GetService(ctx, id)
	if err != nil {
		t.Fatalf("GetService failed: %v", err)
	}
	t.Logf("GetService: %+v", got)
	if got.Name != "test-service" {
		t.Fatalf("Name mismatch: got %s", got.Name)
	}
	hasInvert := got.InvertPolltime != ""
	if hasInvert && got.InvertPolltime != "1" {
		t.Fatalf("InvertPolltime mismatch: got %q", got.InvertPolltime)
	}

	// InvertPolltime left empty is not sent, so the stored value stays.
	service.Description = "test-service-description-updated"
	service.InvertPolltime = ""
	err = controller.UpdateService(ctx, id, service)
	if err != nil {
		t.Fatalf("UpdateService failed: %v", err)
	}

	got, err = controller.GetService(ctx, id)
	if err != nil {
		t.Fatalf("GetService after update failed: %v", err)
	}
	if got.Description != "test-service-description-updated" {
		t.Fatalf("Description not updated: got %s", got.Description)
	}
	if hasInvert && got.InvertPolltime != "1" {
		t.Fatalf("InvertPolltime lost on update without it: got %q", got.InvertPolltime)
	}

	err = controller.DeleteService(ctx, id)
	if err != nil {
		t.Fatalf("DeleteService failed: %v", err)
	}
	t.Log("DeleteService: deleted")
}
