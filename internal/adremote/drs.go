package adremote

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/drsr/drsuapi/v4"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	"github.com/oiweiwei/go-msrpc/msrpc/erref/win32"
	"github.com/oiweiwei/go-msrpc/ndr"
)

type drsOperation func(context.Context, drsuapi.DrsuapiClient, *drsuapi.Handle) error

func (c *Client) drs(ctx context.Context, fn drsOperation) error {
	ctx, cc, err := c.Connect(ctx)
	if err != nil {
		return err
	}
	defer cc.Close(ctx)
	client, err := drsuapi.NewDrsuapiClient(ctx, cc, dcerpc.WithSeal(), dcerpc.WithEndpoint("ncacn_ip_tcp:"))
	if err != nil {
		return err
	}
	data, err := ndr.Marshal(&drsuapi.ExtensionsInt{Flags: drsuapi.ExtStrongEncryption}, ndr.Opaque)
	if err != nil {
		return err
	}
	bind, err := client.Bind(ctx, &drsuapi.BindRequest{Client: &drsuapi.Extensions{Data: data}})
	if err != nil {
		return err
	}
	defer client.Unbind(ctx, &drsuapi.UnbindRequest{DRS: bind.DRS})
	return fn(ctx, client, bind.DRS)
}
func (c *Client) Neighbors(ctx context.Context) ([]*drsuapi.DSReplicationNeighbor, error) {
	results, err := c.NeighborsByPartition(ctx, []string{""})
	if err != nil {
		return nil, err
	}
	return results[0].Neighbors, results[0].Err
}

type PartitionNeighbors struct {
	Partition string
	Neighbors []*drsuapi.DSReplicationNeighbor
	Err       error
}

// NeighborsByPartition reads each naming context over one DRS bind. An empty
// partition DN requests the server's default enumeration.
func (c *Client) NeighborsByPartition(ctx context.Context, partitions []string) ([]PartitionNeighbors, error) {
	out := make([]PartitionNeighbors, 0, len(partitions))
	err := c.drs(ctx, func(ctx context.Context, client drsuapi.DrsuapiClient, h *drsuapi.Handle) error {
		for _, partition := range partitions {
			neighbors, err := readNeighbors(ctx, client, h, partition)
			out = append(out, PartitionNeighbors{Partition: partition, Neighbors: neighbors, Err: err})
		}
		return nil
	})
	return out, err
}

func readNeighbors(ctx context.Context, client drsuapi.DrsuapiClient, h *drsuapi.Handle, partition string) ([]*drsuapi.DSReplicationNeighbor, error) {
	resp, err := client.GetReplicationInfo(ctx, &drsuapi.GetReplicationInfoRequest{
		Handle: h, InVersion: 1,
		In: &drsuapi.MessageGetReplicationInfoRequest{Value: &drsuapi.MessageGetReplicationInfoRequest_V1{
			V1: &drsuapi.MessageGetReplicationInfoRequestV1{InfoType: 0, ObjectDN: partition},
		}},
	})
	if err != nil {
		return nil, err
	}
	if resp.Out == nil {
		return nil, fmt.Errorf("empty DRS response")
	}
	neighbors, ok := resp.Out.GetValue().(*drsuapi.DSReplicationNeighbors)
	if !ok || neighbors == nil {
		return nil, fmt.Errorf("unexpected DRS response")
	}
	return neighbors.Neighbor, nil
}

func (c *Client) KCC(ctx context.Context) error {
	// Allow up to 40 seconds for Samba's topology worker, plus binding and retries.
	operation := *c
	operation.rpcTimeout = 60 * time.Second
	ctx, cancel := context.WithTimeout(ctx, operation.rpcTimeout)
	defer cancel()
	return executeKCC(ctx, operation.drs)
}

func executeKCC(ctx context.Context, bind func(context.Context, drsOperation) error) error {
	// During startup Samba can report DS_BUSY as EPT_S_CANT_PERFORM_OP.
	// go-msrpc closes the transport on a fault, so each retry needs a new bind.
	delay := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		busy := false
		err := bind(ctx, func(ctx context.Context, client drsuapi.DrsuapiClient, h *drsuapi.Handle) error {
			_, err := client.ExecuteKCC(ctx, &drsuapi.ExecuteKCCRequest{
				Handle: h, InVersion: 1,
				In: &drsuapi.MessageKCCExecute{Value: &drsuapi.MessageKCCExecute_V1{V1: &drsuapi.MessageKCCExecuteV1{}}},
			})
			// Never retry endpoint discovery, authentication or bind failures.
			busy = errors.Is(err, win32.EptSCantPerformOp) || errors.Is(err, win32.ErrorDsBusy)
			return err
		})
		if !busy || attempt >= 8 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 2*time.Second)
	}
}

func (c *Client) Sync(ctx context.Context, nc string, sourceGUID []byte) error {
	var guid dtyp.UUID
	if len(sourceGUID) != 16 {
		return fmt.Errorf("invalid source DSA GUID")
	}
	if err := ndr.Unmarshal(sourceGUID, &guid, ndr.Opaque); err != nil {
		return err
	}
	// SyncReplica can wait for a complete replication cycle. Keep its budget
	// separate from short inspection RPCs and never mutate the shared client.
	operation := *c
	operation.rpcTimeout = c.SyncTimeout
	if operation.rpcTimeout <= 0 {
		operation.rpcTimeout = 5 * time.Minute
	}
	return operation.drs(ctx, func(ctx context.Context, client drsuapi.DrsuapiClient, h *drsuapi.Handle) error {
		count := uint32(len(utf16.Encode([]rune(nc))))
		_, err := client.SyncReplica(ctx, &drsuapi.SyncReplicaRequest{Handle: h, Version: 1, Sync: &drsuapi.MessageReplicaSync{Value: &drsuapi.MessageReplicaSync_V1{V1: &drsuapi.MessageReplicaSyncV1{NC: &drsuapi.DSName{StringName: nc, NameLength: count, Length: 56 + 2*(count+1)}, DSASourceID: &guid, Options: 0x10}}}})
		return err
	})
}
