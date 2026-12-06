//go:build unix

package fabric

import (
	"fmt"
	"os"
	"syscall"
)

// lockFile takes an exclusive advisory lock so two processes cannot append to
// the same journal.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("fabric: %s is in use by another store", path)
	}
	return f, nil
}

func unlockFile(f *os.File) {
	if f == nil {
		return
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	f.Close()
}
