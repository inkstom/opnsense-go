package haproxy

import (
	"testing"
)

func TestHAProxyLua(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddLua, c.GetLua, c.UpdateLua, c.DeleteLua,
		&Lua{Enabled: "1", Name: "ogo-test-lua", Description: "created", Preload: "1", FilenameScheme: "id",
			Content: "core.register_fetches(\"ogo_test\", function(txn) return \"1\" end)\n"},
		&Lua{Enabled: "0", Name: "ogo-test-lua2", Preload: "0", FilenameScheme: "name", Content: "-- ogo test\n"},
	)
}
