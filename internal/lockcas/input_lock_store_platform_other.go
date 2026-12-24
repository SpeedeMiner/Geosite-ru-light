//go:build !linux

package lockcas

import (
	"fmt"
	"os"
)

func storePlatformSupported() error {
	return fmt.Errorf("protected reviewed store requires Linux")
}

func openStoreDirectory(string) (*os.File, error) {
	return nil, storePlatformSupported()
}

func openStoreNoFollow(string, int, os.FileMode) (*os.File, error) {
	return nil, storePlatformSupported()
}

func lockStoreWriter(*os.File) error {
	return storePlatformSupported()
}
