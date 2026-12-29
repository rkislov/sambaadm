//go:build !linux

package service

import "os"

func homeOwned(os.FileInfo, int) bool { return false }
