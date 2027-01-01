package udpbroadcastrelay

import (
	"context"
	"fmt"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// The plugin's add_relay, set_relay and del_relay save the config and then
// reload the relays themselves, answering the reload result ("OK") instead of
// "saved"/"deleted". There is no separate reconfigure.

type relayResult struct {
	Result      string         `json:"result"`
	Validations map[string]any `json:"validations"`
}

func (c *Controller) relayCall(ctx context.Context, endpoint, id string, resource *Relay) (*relayResult, error) {
	opts := api.RPCOpts{BaseEndpoint: endpoint, Method: "POST"}
	if id != "" {
		opts.PathParameters = []string{id}
	}
	if resource != nil {
		opts.BodyParameters = map[string]interface{}{RelayOpts.Monad: resource}
	}
	return api.Call(c.Client(), ctx, opts, &relayResult{})
}

func relayError(endpoint string, res *relayResult) error {
	if res.Result == "OK" {
		return nil
	}
	return fmt.Errorf("%s answered %q, validations: %v", endpoint, res.Result, res.Validations)
}

// AddRelay creates the relay and returns its UUID. add_relay doesn't return
// the UUID, so it is looked up by InstanceID, which the plugin keeps unique.
// When the relay was saved but the reload failed, the UUID comes back with the
// error, so the caller can still track the object.
func (c *Controller) AddRelay(ctx context.Context, resource *Relay) (string, error) {
	res, err := c.relayCall(ctx, RelayOpts.AddEndpoint, "", resource)
	if err != nil {
		return "", err
	}
	if res.Result == "failed" {
		return "", relayError(RelayOpts.AddEndpoint, res)
	}
	search := &struct {
		Rows []struct {
			UUID       string `json:"uuid"`
			InstanceID string `json:"InstanceID"`
		} `json:"rows"`
	}{}
	searchOpts := api.RPCOpts{BaseEndpoint: "/udpbroadcastrelay/settings/search_relay", Method: "GET"}
	if _, err := api.Call(c.Client(), ctx, searchOpts, search); err != nil {
		return "", fmt.Errorf("find the new relay: %w", err)
	}
	for _, row := range search.Rows {
		if row.InstanceID == resource.InstanceID {
			return row.UUID, relayError(RelayOpts.AddEndpoint, res)
		}
	}
	return "", fmt.Errorf("relay with instance ID %s not found after add (result %q)", resource.InstanceID, res.Result)
}

func (c *Controller) UpdateRelay(ctx context.Context, id string, resource *Relay) error {
	res, err := c.relayCall(ctx, RelayOpts.UpdateEndpoint, id, resource)
	if err != nil {
		return err
	}
	return relayError(RelayOpts.UpdateEndpoint, res)
}

// DeleteRelay deletes the relay; a missing UUID answers "not found", which is
// returned as an error like the generated deletes do.
func (c *Controller) DeleteRelay(ctx context.Context, id string) error {
	res, err := c.relayCall(ctx, RelayOpts.DeleteEndpoint, id, nil)
	if err != nil {
		return err
	}
	return relayError(RelayOpts.DeleteEndpoint, res)
}
