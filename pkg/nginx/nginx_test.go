package nginx

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func testController(t *testing.T) *Controller {
	t.Helper()
	if os.Getenv("OPNSENSE_URI") == "" {
		t.Skip("OPNSENSE_URI not set")
	}
	return &Controller{Api: api.NewClient(api.Options{
		Uri:           os.Getenv("OPNSENSE_URI"),
		APIKey:        os.Getenv("OPNSENSE_API_KEY"),
		APISecret:     os.Getenv("OPNSENSE_API_SECRET"),
		AllowInsecure: true,
		MaxBackoff:    30,
		MinBackoff:    1,
		MaxRetries:    4,
	})}
}

// TestReverseProxyChain builds the objects a reverse proxy needs, linked the
// way the GUI links them, reads each back, updates it, and deletes them in
// dependency order. nginx stays disabled, so nothing listens.
func TestReverseProxyChain(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	var cleanup []func()
	defer func() {
		for i := len(cleanup) - 1; i >= 0; i-- {
			cleanup[i]()
		}
	}()
	add := func(kind, id string, err error, del func(context.Context, string) error) string {
		t.Helper()
		if err != nil {
			if strings.Contains(err.Error(), "status code 404") {
				t.Skip("os-nginx plugin not installed")
			}
			t.Fatalf("add %s: %v", kind, err)
		}
		cleanup = append(cleanup, func() {
			if err := del(ctx, id); err != nil {
				t.Errorf("delete %s %s: %v", kind, id, err)
			}
		})
		return id
	}

	srv := &UpstreamServer{Description: "tf-test-nginx", Server: "192.0.2.10", Port: "8080", Priority: "1"}
	srvID, err := c.AddUpstreamServer(ctx, srv)
	srvID = add("upstream server", srvID, err, c.DeleteUpstreamServer)

	up := &Upstream{
		Description:            "tf-test-nginx",
		Serverentries:          api.SelectedMapList{srvID},
		XForwardedHostVerbatim: "0",
		ProxyProtocol:          "0",
		Store:                  "0",
		TlsEnable:              "0",
		TlsSessionReuse:        "1",
		TlsVerify:              "1",
		TlsProtocolVersions:    api.SelectedMapList{"TLSv1.2", "TLSv1.3"},
	}
	upID, err := c.AddUpstream(ctx, up)
	upID = add("upstream", upID, err, c.DeleteUpstream)

	loc := &Location{
		Description: "tf-test-nginx", Urlpattern: "/", Upstream: api.SelectedMap(upID),
		EnableSecrules: "0", EnableLearningMode: "0", CacheMinUses: "1", CacheBackgroundUpdate: "0", CacheLock: "0",
		CacheRevalidate: "0", AdvancedAcl: "0", PhpEnable: "0", Honeypot: "0", Websocket: "0", UpstreamKeepalive: "0",
		ProxyIgnoreClientAbort: "0", ProxyRequestBuffering: "1", ProxyBuffering: "1", ProxySslServerName: "0",
		ProxyInterceptErrors: "Inherit",
	}
	locID, err := c.AddLocation(ctx, loc)
	locID = add("location", locID, err, c.DeleteLocation)

	hs := &HttpServer{
		Servername: api.SelectedMapList{"tf-test.example.com"}, ListenHttpAddress: api.SelectedMapList{"127.0.0.1:18080"},
		Locations: api.SelectedMapList{locID}, VerifyClient: "off", AccessLogFormat: "main", ErrorLogLevel: "error",
		TlsProtocols: api.SelectedMapList{"TLSv1.2", "TLSv1.3"}, LogHandshakes: "1", EnableAcmeSupport: "0",
		Http2: "1", TlsPreferServerCiphers: "1", Sendfile: "1", ClientHeaderBufferSize: "1",
		LargeClientHeaderBuffersNumber: "4", LargeClientHeaderBuffersSize: "8",
		DefaultServer: "0", TlsRejectHandshake: "0", ProxyProtocol: "0", HttpsOnly: "0", EnableHttp3: "0",
		OcspStapling: "0", OcspVerify: "0", BlockNonpublicData: "0", DisableBotProtection: "0", DisableGzip: "0",
		NaxsiExtensiveLog: "0", ZeroRtt: "0", ProxyInterceptErrors: "0",
	}
	hsID, err := c.AddHttpServer(ctx, hs)
	hsID = add("http server", hsID, err, c.DeleteHttpServer)

	gotSrv, err := c.GetUpstreamServer(ctx, srvID)
	if err != nil || gotSrv.Server != "192.0.2.10" || gotSrv.Port != "8080" {
		t.Fatalf("get upstream server: %+v, %v", gotSrv, err)
	}
	gotUp, err := c.GetUpstream(ctx, upID)
	if err != nil || !reflect.DeepEqual(gotUp.Serverentries, api.SelectedMapList{srvID}) {
		t.Fatalf("get upstream: %+v, %v", gotUp, err)
	}
	gotLoc, err := c.GetLocation(ctx, locID)
	if err != nil || gotLoc.Upstream != api.SelectedMap(upID) {
		t.Fatalf("get location: %+v, %v", gotLoc, err)
	}
	gotHs, err := c.GetHttpServer(ctx, hsID)
	if err != nil || !reflect.DeepEqual(gotHs.Locations, api.SelectedMapList{locID}) ||
		!reflect.DeepEqual(gotHs.ListenHttpAddress, api.SelectedMapList{"127.0.0.1:18080"}) {
		t.Fatalf("get http server: %+v, %v", gotHs, err)
	}

	gotSrv.Port = "8081"
	if err := c.UpdateUpstreamServer(ctx, srvID, gotSrv); err != nil {
		t.Fatalf("update upstream server: %v", err)
	}
	if got, err := c.GetUpstreamServer(ctx, srvID); err != nil || got.Port != "8081" {
		t.Fatalf("read back upstream server: %+v, %v", got, err)
	}

	if _, err := c.GetUpstreamServer(ctx, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("get of a missing upstream server succeeded")
	}
}

// TestSettings sets a field in every section, reads them back and restores
// the original settings. It does not reconfigure.
func TestSettings(t *testing.T) {
	c := testController(t)
	ctx := context.Background()

	orig, err := c.SettingsGet(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "status code 404") {
			t.Skip("os-nginx plugin not installed")
		}
		t.Fatal(err)
	}
	defer func() {
		if _, err := c.SettingsSet(ctx, &orig.Nginx); err != nil {
			t.Errorf("restore: %v", err)
		}
	}()

	want := orig.Nginx
	want.General.BanTtl = "60"
	want.Webgui.Limitnetworks = "1"
	want.Http.Workerconnections = "2048"
	want.Http.BanResponse = "444"
	want.Http.BotsUa = api.SelectedMapList{"Nmap", "sqlmap"}
	if res, err := c.SettingsSet(ctx, &want); err != nil || res.Result != "saved" {
		t.Fatalf("set: %+v, %v", res, err)
	}
	got, err := c.SettingsGet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Nginx, want) {
		t.Fatalf("read back %+v, want %+v", got.Nginx, want)
	}
}
