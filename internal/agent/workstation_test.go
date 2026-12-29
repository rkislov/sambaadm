package agent

import (
	"strings"
	"testing"
)

func TestWorkstationClientBoundary(t *testing.T) {
	c := &Client{Config: Config{HostNode: "pc", Nodes: []Node{{Name: "pc", Workstation: true}}}}
	for _, method := range []string{"sysvol.read", "kea.gss.ad.apply", "samba.audit.apply", "other"} {
		if err := c.Call(t.Context(), "", method, nil, nil); err == nil || !strings.Contains(err.Error(), "workstation") {
			t.Fatalf("%s reached signing or transport: %v", method, err)
		}
	}
	for _, method := range []string{"health", "host.inventory", "fleet.inventory", "fleet.apply", "fleet.plan"} {
		if !WorkstationMethod(method) {
			t.Fatal(method)
		}
	}
}
