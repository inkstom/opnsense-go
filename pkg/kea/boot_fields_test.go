package kea

import (
	"context"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// TestBootFieldsV4 round-trips the BOOTP server_hostname and boot_file_name
// fields (OPNsense 26.7.11 and later) on a subnet and a reservation, checks
// that an update leaving them nil keeps them, and that "" clears them.
func TestBootFieldsV4(t *testing.T) {
	if versionBelow(opnsenseVersion(t), 26, 7, 11) {
		t.Skip("server_hostname and boot_file_name need OPNsense 26.7.11 or later")
	}
	c := newDdnsTestController()
	ctx := context.Background()

	subnet := &SubnetV4{
		Subnet:                "192.168.205.0/24",
		MatchClientId:         "1",
		OptionDataAutoCollect: "0",
		OptionData:            OptionDataV4{DomainNameServers: api.SelectedMapList{}, Routers: api.SelectedMapList{}, NtpServers: api.SelectedMapList{}, TimeServers: api.SelectedMapList{}, DomainSearch: api.SelectedMapListOrdered{}},
		ServerHostname:        ptr("boot.example.com"),
		BootFileName:          ptr("pxelinux.0"),
		Description:           "tfacc boot fields",
	}
	subnetID, err := c.AddSubnetV4(ctx, subnet)
	if err != nil {
		t.Fatalf("add subnet: %v", err)
	}
	t.Cleanup(func() {
		if err := c.DeleteSubnetV4(ctx, subnetID); err != nil {
			t.Errorf("delete subnet: %v", err)
		}
	})

	res := &ReservationV4{
		Subnet:         api.SelectedMap(subnetID),
		IpAddress:      "192.168.205.10",
		HwAddress:      "02:00:00:00:02:05",
		ServerHostname: ptr("rboot.example.com"),
		BootFileName:   ptr("ipxe.efi"),
	}
	resID, err := c.AddReservationV4(ctx, res)
	if err != nil {
		t.Fatalf("add reservation: %v", err)
	}
	t.Cleanup(func() {
		if err := c.DeleteReservationV4(ctx, resID); err != nil {
			t.Errorf("delete reservation: %v", err)
		}
	})

	check := func(sHost, sFile, rHost, rFile string) {
		t.Helper()
		s, err := c.GetSubnetV4(ctx, subnetID)
		if err != nil {
			t.Fatalf("get subnet: %v", err)
		}
		r, err := c.GetReservationV4(ctx, resID)
		if err != nil {
			t.Fatalf("get reservation: %v", err)
		}
		got := [4]string{deref(s.ServerHostname), deref(s.BootFileName), deref(r.ServerHostname), deref(r.BootFileName)}
		if want := [4]string{sHost, sFile, rHost, rFile}; got != want {
			t.Fatalf("boot fields = %q, want %q", got, want)
		}
	}
	check("boot.example.com", "pxelinux.0", "rboot.example.com", "ipxe.efi")

	// Callers that don't set the fields keep them.
	subnet.ServerHostname, subnet.BootFileName, subnet.Description = nil, nil, "tfacc boot fields 2"
	res.ServerHostname, res.BootFileName, res.Hostname = nil, nil, "tfacc-boot"
	if err := c.UpdateSubnetV4(ctx, subnetID, subnet); err != nil {
		t.Fatalf("update subnet: %v", err)
	}
	if err := c.UpdateReservationV4(ctx, resID, res); err != nil {
		t.Fatalf("update reservation: %v", err)
	}
	check("boot.example.com", "pxelinux.0", "rboot.example.com", "ipxe.efi")

	subnet.ServerHostname, subnet.BootFileName = ptr(""), ptr("")
	res.ServerHostname, res.BootFileName = ptr(""), ptr("")
	if err := c.UpdateSubnetV4(ctx, subnetID, subnet); err != nil {
		t.Fatalf("clear subnet: %v", err)
	}
	if err := c.UpdateReservationV4(ctx, resID, res); err != nil {
		t.Fatalf("clear reservation: %v", err)
	}
	check("", "", "", "")
}
