//go:build windows

package runner

import (
	"os/exec"
	"syscall"
)

func procAttr() *syscall.SysProcAttr { return nil }

func interrupt(cmd *exec.Cmd) error { return cmd.Process.Kill() }
