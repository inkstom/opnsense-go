package haproxy

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
	"github.com/browningluke/opnsense-go/pkg/errs"
)

func crudController() *Controller {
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

// testCRUD adds create, reads it back, updates it to updated, reads that back,
// deletes it and expects a not-found read. Both values must be written in
// full, as OPNsense reads them back.
func testCRUD[T any](t *testing.T,
	add func(context.Context, *T) (string, error),
	get func(context.Context, string) (*T, error),
	update func(context.Context, string, *T) error,
	del func(context.Context, string) error,
	create, updated *T,
) {
	t.Helper()
	ctx := context.Background()

	id, err := add(ctx, create)
	if err != nil {
		if strings.Contains(err.Error(), "status code 404") {
			t.Skip("os-haproxy plugin not installed")
		}
		t.Fatal(err)
	}
	deleted := false
	t.Cleanup(func() {
		if !deleted {
			_ = del(ctx, id)
		}
	})

	for _, want := range []*T{create, updated} {
		if want == updated {
			if err := update(ctx, id, updated); err != nil {
				t.Fatal(err)
			}
		}
		got, err := get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("read back:\n got %+v\nwant %+v", got, want)
		}
	}

	if err := del(ctx, id); err != nil {
		t.Fatal(err)
	}
	deleted = true
	if _, err := get(ctx, id); !errors.Is(err, errs.ErrNotFound) {
		t.Fatalf("get after delete: want ErrNotFound, got %v", err)
	}
}
