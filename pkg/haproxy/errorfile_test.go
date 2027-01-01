package haproxy

import (
	"testing"
)

func TestHAProxyErrorfile(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddErrorfile, c.GetErrorfile, c.UpdateErrorfile, c.DeleteErrorfile,
		&Errorfile{Name: "ogo-test-errorfile", Description: "created", Code: "x503",
			Content: "HTTP/1.0 503 Service Unavailable\nContent-Type: text/plain\n\nogo test 503\n"},
		&Errorfile{Name: "ogo-test-errorfile2", Code: "x429",
			Content: "HTTP/1.0 429 Too Many Requests\nContent-Type: text/plain\n\nogo test 429\n"},
	)
}
