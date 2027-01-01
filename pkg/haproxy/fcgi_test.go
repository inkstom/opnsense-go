package haproxy

import (
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestHAProxyFcgi(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddFcgi, c.GetFcgi, c.UpdateFcgi, c.DeleteFcgi,
		&Fcgi{Enabled: "1", Name: "ogo-test-fcgi", Docroot: "/var/www", LogStderr: "0", KeepConn: "1", GetValues: "0", MpxsConns: "0", LinkedActions: api.SelectedMapListOrdered{}},
		&Fcgi{Enabled: "0", Name: "ogo-test-fcgi2", Description: "test", Docroot: "/srv/www", Index: "index.php", PathInfo: "^(/.+\\.php)(/.*)?$", LogStderr: "1", KeepConn: "0", GetValues: "1", MpxsConns: "1", MaxReqs: "50", LinkedActions: api.SelectedMapListOrdered{}},
	)
}
