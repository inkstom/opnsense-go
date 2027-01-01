package haproxy

import (
	"context"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestHAProxyGroup(t *testing.T) {
	c := crudController()
	ctx := context.Background()
	userID, err := c.AddUser(ctx, &User{Enabled: "1", Name: "ogo-test-member", Password: "ogo-test-secret"})
	if err != nil {
		t.Skipf("creating member user: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteUser(ctx, userID) })

	testCRUD(t, c.AddGroup, c.GetGroup, c.UpdateGroup, c.DeleteGroup,
		&Group{Enabled: "1", Name: "ogo-test-group", Description: "created", Members: api.SelectedMapList{userID}, AddUserlist: "1"},
		&Group{Enabled: "0", Name: "ogo-test-group2", Description: "", Members: nil, AddUserlist: "0"},
	)
}
