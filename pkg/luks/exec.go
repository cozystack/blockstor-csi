// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Command is one invocation of an external binary.
type Command struct {
	Name string
	Args []string
	// Stdin is written to the child's standard input. Keys travel this way,
	// never on the command line.
	Stdin []byte
}

// CommandResult is what a command left behind. A non-zero ExitCode is not an error
// of Run: callers decide what each exit code means.
type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Executor runs commands. Run returns an error only when the command could not
// be run at all or the context ended.
type Executor interface {
	Run(ctx context.Context, cmd Command) (CommandResult, error)
}

// OSExecutor runs commands on the host.
type OSExecutor struct {
	// Env is appended to the environment of every command.
	Env []string
}

// DefaultEnv is the environment cryptsetup needs inside a container whose
// /run/udev is the host's: without it cryptsetup waits for a udev cookie that
// never comes (seen on Talos).
var DefaultEnv = []string{"DM_DISABLE_UDEV=1"}

func (e OSExecutor) Run(ctx context.Context, c Command) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)

	cmd.Env = append(os.Environ(), e.Env...)

	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}

	var stdout, stderr bytes.Buffer

	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	res := CommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()

		if ctx.Err() != nil {
			return res, ctx.Err()
		}

		return res, nil
	}

	if err != nil {
		return res, fmt.Errorf("failed to run %s: %w", c.Name, err)
	}

	return res, nil
}
