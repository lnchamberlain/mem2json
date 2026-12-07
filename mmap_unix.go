//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// mapCapture maps the capture read-only, so the OS pages it in on demand
// instead of copying the whole file into RAM.
func mapCapture(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() // the mapping stays valid after the file is closed

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, errors.New("capture is empty")
	}
	if int64(int(size)) != size {
		return nil, errors.New("capture is too large to map on this platform")
	}
	return syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
}
