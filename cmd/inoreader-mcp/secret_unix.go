//go:build darwin || linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// readSecretInteractive prompts on stderr and reads a secret from /dev/tty with echo disabled.
func readSecretInteractive(prompt string, stderr io.Writer) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("cannot open terminal for secret prompt (use --secret-stdin for non-interactive input): %w", err)
	}
	defer tty.Close()

	sttyBin := "/bin/stty"
	if _, err := os.Stat(sttyBin); err != nil {
		sttyBin = "stty"
	}

	disable := exec.Command(sttyBin, "-echo")
	disable.Stdin = tty
	if err := disable.Run(); err != nil {
		return "", fmt.Errorf("failed to disable terminal echo (use --secret-stdin): %w", err)
	}
	defer func() {
		enable := exec.Command(sttyBin, "echo")
		enable.Stdin = tty
		_ = enable.Run()
		fmt.Fprintln(stderr)
	}()

	fmt.Fprint(stderr, prompt)
	line, err := bufio.NewReader(io.LimitReader(tty, 4096)).ReadString('\n')
	if err != nil && !strings.HasSuffix(line, "\n") && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
