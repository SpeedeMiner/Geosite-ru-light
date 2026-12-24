//go:build linux

package lockcas

import (
	"os"
	"syscall"
)

func storePlatformSupported() error { return nil }

func openStoreDirectory(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

func openStoreNoFollow(path string, flags int, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flags|syscall.O_NOFOLLOW, mode)
}

func lockStoreWriter(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}
