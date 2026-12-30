package adremote

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/drsr/drsuapi/v4"
	"github.com/oiweiwei/go-msrpc/msrpc/erref/win32"
)

type kccClient struct {
	drsuapi.DrsuapiClient
	err error
}

func (c kccClient) ExecuteKCC(context.Context, *drsuapi.ExecuteKCCRequest, ...dcerpc.CallOption) (*drsuapi.ExecuteKCCResponse, error) {
	return nil, c.err
}

func TestExecuteKCC(t *testing.T) {
	fault := fmt.Errorf("response: decode packet: %w", win32.FromCode(0x6d8))
	for _, tc := range []struct {
		name      string
		failure   error
		atBind    bool
		failCount int
		timeout   time.Duration
		wantBinds int
		wantErr   error
	}{
		{"Samba startup", fault, false, 2, time.Minute, 3, nil},
		{"directory busy", win32.ErrorDsBusy, false, 1, time.Minute, 2, nil},
		{"permanent failure", win32.ErrorAccessDenied, false, 1, time.Minute, 1, win32.ErrorAccessDenied},
		{"endpoint failure", fault, true, 1, time.Minute, 1, fault},
		{"persistent fault", fault, false, 9, time.Minute, 8, fault},
		{"deadline during delay", fault, false, 1, 100 * time.Millisecond, 1, context.DeadlineExceeded},
		{"already expired", nil, false, 0, 0, 0, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
				defer cancel()
				binds := 0
				err := executeKCC(ctx, func(ctx context.Context, run drsOperation) error {
					binds++
					client := kccClient{}
					if binds <= tc.failCount {
						if tc.atBind {
							return tc.failure
						}
						client.err = tc.failure
					}
					return run(ctx, client, &drsuapi.Handle{})
				})
				if !errors.Is(err, tc.wantErr) || binds != tc.wantBinds {
					t.Fatalf("got %d binds, %v; want %d, %v", binds, err, tc.wantBinds, tc.wantErr)
				}
			})
		})
	}
}
