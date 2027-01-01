package haproxy

import (
	"testing"

	"github.com/browningluke/opnsense-go/pkg/api"
)

func TestHAProxyCpu(t *testing.T) {
	c := crudController()
	testCRUD(t, c.AddCpu, c.GetCpu, c.UpdateCpu, c.DeleteCpu,
		&Cpu{Enabled: "1", Name: "ogo-test-cpu", ThreadID: "x1", CPUID: api.SelectedMapList{"x0"}},
		&Cpu{Enabled: "0", Name: "ogo-test-cpu2", ThreadID: "all", CPUID: api.SelectedMapList{"x0", "x1"}},
	)
}
