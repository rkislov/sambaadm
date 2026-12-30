//go:build !windows

package updates

import (
	"os"
	"syscall"
)

func trustedKeyOwner(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
