//go:build windows

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// readSecretInteractive prompts for a secret with echo disabled via PowerShell Read-Host -AsSecureString.
func readSecretInteractive(prompt string, stderr io.Writer) (string, error) {
	bin := "powershell.exe"
	if root := os.Getenv("SystemRoot"); root != "" {
		candidate := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if _, err := os.Stat(candidate); err == nil {
			bin = candidate
		}
	}
	fmt.Fprint(stderr, prompt)
	script := `
$ErrorActionPreference = 'Stop'
$sec = Read-Host -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try { [Console]::Out.Write([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)) }
finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
`
	cmd := exec.Command(bin, "-NoProfile", "-NonInteractive", "-Command", script)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("failed to read secret interactively (use --secret-stdin): %w", err)
	}
	fmt.Fprintln(stderr)
	return strings.TrimSpace(stdout.String()), nil
}
