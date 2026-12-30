package updates

import "os"

// The ALT updater's /etc override has no Windows equivalent.
func trustedKeyOwner(os.FileInfo) bool { return false }
