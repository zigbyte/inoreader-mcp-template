//go:build !darwin && !linux && !windows

package main

import (
	"errors"
	"io"
)

func readSecretInteractive(string, io.Writer) (string, error) {
	return "", errors.New("interactive secret prompt is not supported on this platform; use --secret-stdin")
}
