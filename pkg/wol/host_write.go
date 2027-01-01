package wol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/browningluke/opnsense-go/pkg/api"
	"github.com/browningluke/opnsense-go/pkg/errs"
)

// Wake-on-LAN hosts have no service to reconfigure.

func (c *Controller) AddHost(ctx context.Context, resource *Host) (string, error) {
	return api.Add(c.Client(), ctx, HostOpts, resource)
}

func (c *Controller) UpdateHost(ctx context.Context, id string, resource *Host) error {
	return api.Update(c.Client(), ctx, HostOpts, resource, id)
}

// DeleteHost deletes the host. del_host answers an empty body whether or not
// the host existed, so the result is confirmed with a get.
func (c *Controller) DeleteHost(ctx context.Context, id string) error {
	opts := api.RPCOpts{BaseEndpoint: HostOpts.DeleteEndpoint, Method: "POST", PathParameters: []string{id}}
	if _, err := api.Call(c.Client(), ctx, opts, &json.RawMessage{}); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err := c.GetHost(ctx, id)
	if errors.Is(err, errs.ErrNotFound) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("wake-on-LAN host %s still exists after delete", id)
	}
	return err
}
