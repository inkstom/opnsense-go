package haproxy

import (
	"testing"
)

func TestHAProxyMapfile(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddMapfile, c.GetMapfile, c.UpdateMapfile, c.DeleteMapfile,
		&Mapfile{Name: "ogo-test-mapfile", Description: "created", Type: "dom", Content: "app.example.com backend_a\n"},
		&Mapfile{Name: "ogo-test-mapfile2", Type: "ip", Content: "192.0.2.0/24 backend_b\n", Url: "https://example.com/map.txt"},
	)
}
