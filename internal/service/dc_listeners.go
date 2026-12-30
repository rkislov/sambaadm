package service

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Only fixed AD endpoints are reported. Do not expose socket addresses, owners or peers.
type DCListener struct {
	Network string
	Port    int
	Service string
	Open    bool
}

var dcEndpoints = []DCListener{
	{"tcp", 53, "DNS", false}, {"tcp", 88, "Kerberos", false}, {"tcp", 135, "RPC", false},
	{"tcp", 139, "NetBIOS", false}, {"tcp", 389, "LDAP", false}, {"tcp", 445, "SMB", false},
	{"tcp", 464, "kpasswd", false}, {"tcp", 636, "LDAPS", false},
	{"tcp", 3268, "GC", false}, {"tcp", 3269, "GC TLS", false},
	{"udp", 53, "DNS", false}, {"udp", 88, "Kerberos", false}, {"udp", 137, "NetBIOS NS", false},
	{"udp", 138, "NetBIOS DGM", false}, {"udp", 389, "CLDAP", false}, {"udp", 464, "kpasswd", false},
}

func socketTable(ctx context.Context, r io.Reader, network string, ports map[int]bool) error {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "local_address") {
		return fmt.Errorf("invalid socket table")
	}
	state := "0A" // TCP_LISTEN
	if network == "udp" {
		state = "07" // bound, unconnected datagram socket
	}
	for scanner.Scan() {
		if e := ctx.Err(); e != nil {
			return e
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			return fmt.Errorf("invalid socket row")
		}
		if fields[3] != state {
			continue
		}
		_, raw, ok := strings.Cut(fields[1], ":")
		port, e := strconv.ParseUint(raw, 16, 16)
		if !ok || e != nil {
			return fmt.Errorf("invalid local port")
		}
		if _, tracked := ports[int(port)]; tracked || network == "tcp" && port >= 49152 {
			ports[int(port)] = true
		}
	}
	return scanner.Err()
}

func dcListeners(ctx context.Context, dir string) ([]DCListener, *int) {
	var dynamic *int
	var out []DCListener
	for _, network := range []string{"tcp", "udp"} {
		ports := map[int]bool{}
		for _, endpoint := range dcEndpoints {
			if endpoint.Network == network {
				ports[endpoint.Port] = false
			}
		}
		complete := true
		for _, suffix := range []string{"", "6"} {
			f, e := os.Open(filepath.Join(dir, network+suffix))
			if os.IsNotExist(e) && suffix == "6" {
				continue
			}
			if e != nil {
				complete = false
				break
			}
			e = socketTable(ctx, f, network, ports)
			f.Close()
			if e != nil {
				complete = false
				break
			}
		}
		if !complete || ctx.Err() != nil {
			continue
		}
		if network == "tcp" {
			// Count each local number once across addresses and IP families.
			count := 0
			for port := range ports {
				if port >= 49152 {
					count++
				}
			}
			dynamic = &count
		}
		for _, endpoint := range dcEndpoints {
			if endpoint.Network == network {
				endpoint.Open = ports[endpoint.Port]
				out = append(out, endpoint)
			}
		}
	}
	return out, dynamic
}
