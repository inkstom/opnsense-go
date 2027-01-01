package haproxy

import (
	"testing"
)

func TestHAProxyUser(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddUser, c.GetUser, c.UpdateUser, c.DeleteUser,
		&User{Enabled: "1", Name: "ogo-test-user", Description: "created", Password: "ogo-test-secret"},
		&User{Enabled: "0", Name: "ogo-test-user2", Description: "", Password: "$6$salt$hash"},
	)
}
