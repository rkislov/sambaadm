package service

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFleetDCListeners(t *testing.T) {
	dir := t.TempDir()
	write := func(name, rows string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(" sl local_address rem_address st\n"+rows), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if rows, count := dcListeners(t.Context(), dir); len(rows) != 0 || count != nil {
		t.Fatal(rows, count)
	}
	write("tcp", "0: 00000000:01BD 00000000:0000 0A\n1: 00000000:0185 00000000:0000 01\n2: 00000000:002A 00000000:0000 0A\n3: 00000000:C000 00000000:0000 0A\n4: 00000000:FFFF 00000000:0000 0A\n5: 00000000:BFFF 00000000:0000 0A\n6: 00000000:C001 00000000:0000 01\n")
	write("tcp6", "0: 00000000000000000000000000000000:027C 00000000000000000000000000000000:0000 0A\n1: 00000000000000000000000000000000:C000 00000000000000000000000000000000:0000 0A\n")
	write("udp", "0: 00000000:0035 00000000:0000 07\n1: 00000000:0058 00000000:0000 01\n")
	rows, count := dcListeners(t.Context(), dir)
	if count == nil || *count != 2 {
		t.Fatal(count)
	}
	if len(rows) != 16 {
		t.Fatal(rows)
	}
	for _, r := range rows {
		want := r.Port == 445 || r.Port == 636 || r.Network == "udp" && r.Port == 53
		if r.Open != want || r.Port == 42 {
			t.Fatal(r)
		}
	}
	write("tcp6", "broken\n")
	if rows, count := dcListeners(t.Context(), dir); len(rows) != 6 || count != nil {
		t.Fatal(rows, count)
	}
	if runtime.GOOS == "linux" && os.Getenv("SAMBAADM_FLEET_ALT_CONTAINER") == "1" {
		tcp, e := net.Listen("tcp4", "127.0.0.1:3268")
		if e != nil {
			t.Fatal(e)
		}
		defer tcp.Close()
		udp, e := net.ListenPacket("udp4", "127.0.0.1:138")
		if e != nil {
			t.Fatal(e)
		}
		defer udp.Close()
		active, _ := dcListeners(t.Context(), "/proc/net")
		found := 0
		for _, r := range active {
			if r.Open && (r.Network == "tcp" && r.Port == 3268 || r.Network == "udp" && r.Port == 138) {
				found++
			}
		}
		if found != 2 {
			t.Fatal(active)
		}
		if n := len(active); n != 16 {
			t.Fatalf("ALT socket tables: %d", n)
		}
	}
}
