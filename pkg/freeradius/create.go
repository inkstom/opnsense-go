package freeradius

import (
	"context"
	"fmt"

	"github.com/browningluke/opnsense-go/pkg/api"
)

// The plugin's older controllers (client, user, LDAP group and the proxy
// objects) answer add with {"result":"saved"} and no UUID, so the generated
// Add<Type> returns "" for them. Create<Type> adds the entry and returns its
// UUID: the one search row that wasn't there before and whose key field
// matches. Two parallel creates with the same key can't be told apart and fail.

type searchResult struct {
	Rows []map[string]any `json:"rows"`
}

func (c *Controller) matchingUUIDs(ctx context.Context, search, key, value string) (map[string]bool, error) {
	opts := api.RPCOpts{
		BaseEndpoint:    search,
		Method:          "POST",
		QueryParameters: map[string]string{},
		BodyParameters:  map[string]interface{}{"current": 1, "rowCount": -1},
	}
	res := &searchResult{}
	if _, err := api.Call(c.Client(), ctx, opts, res); err != nil {
		return nil, fmt.Errorf("search %s: %w", search, err)
	}
	uuids := map[string]bool{}
	for _, row := range res.Rows {
		if fmt.Sprint(row[key]) == value {
			uuids[fmt.Sprint(row["uuid"])] = true
		}
	}
	return uuids, nil
}

func create[K any](c *Controller, ctx context.Context, opts api.ReqOpts, search, key, value string, resource *K) (string, error) {
	before, err := c.matchingUUIDs(ctx, search, key, value)
	if err != nil {
		return "", err
	}
	if _, err := api.Add(c.Client(), ctx, opts, resource); err != nil {
		return "", err
	}
	after, err := c.matchingUUIDs(ctx, search, key, value)
	if err != nil {
		return "", err
	}
	var found []string
	for uuid := range after {
		if !before[uuid] {
			found = append(found, uuid)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s %q was saved, but %d new entries match it, so its UUID is unknown", opts.Monad, value, len(found))
	}
	return found[0], nil
}

func (c *Controller) CreateUser(ctx context.Context, r *User) (string, error) {
	return create(c, ctx, UserOpts, "/freeradius/user/search_user", "username", r.Username, r)
}

func (c *Controller) CreateClient(ctx context.Context, r *Client) (string, error) {
	return create(c, ctx, ClientOpts, "/freeradius/client/search_client", "name", r.Name, r)
}

func (c *Controller) CreateLdapGroup(ctx context.Context, r *LdapGroup) (string, error) {
	return create(c, ctx, LdapGroupOpts, "/freeradius/ldapgroup/search_ldapgroup", "ldapgroupname", r.LdapGroupName, r)
}

func (c *Controller) CreateHomeServer(ctx context.Context, r *HomeServer) (string, error) {
	return create(c, ctx, HomeServerOpts, "/freeradius/proxy/search_homeserver", "name", r.Name, r)
}

func (c *Controller) CreateHomeServerPool(ctx context.Context, r *HomeServerPool) (string, error) {
	return create(c, ctx, HomeServerPoolOpts, "/freeradius/proxy/search_homeserverpool", "name", r.Name, r)
}

func (c *Controller) CreateRealm(ctx context.Context, r *Realm) (string, error) {
	return create(c, ctx, RealmOpts, "/freeradius/proxy/search_realm", "name", r.Name, r)
}
