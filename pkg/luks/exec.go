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

// maxExtraFileBytes bounds what is written into a pipe before the child starts.
// A pipe buffer holds at least 4 KiB on Linux, so the write never blocks.
const maxExtraFileBytes = 4096

// Command is one invocation of an external binary.
type Command struct {
	Name string
	Args []string
	// Stdin is written to the child's standard input. Keys travel this way,
	// never on the command line.
	Stdin []byte
	// ExtraFiles become the child's file descriptors 3, 4, ... in order. Use
	// ExtraFilePath to name them on the command line.
	ExtraFiles [][]byte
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

// ExtraFilePath is the path under which the child process sees ExtraFiles[i].
func ExtraFilePath(i int) string {
	return fmt.Sprintf("/proc/self/fd/%d", 3+i)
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

	var readers []*os.File

	defer func() {
		for _, r := range readers {
			_ = r.Close()
		}
	}()

	for _, data := range c.ExtraFiles {
		if len(data) > maxExtraFileBytes {
			return CommandResult{}, fmt.Errorf("extra file of %d bytes exceeds %d", len(data), maxExtraFileBytes)
		}

		r, w, err := os.Pipe()
		if err != nil {
			return CommandResult{}, fmt.Errorf("failed to create pipe: %w", err)
		}

		readers = append(readers, r)

		_, werr := w.Write(data)
		cerr := w.Close()

		if werr != nil || cerr != nil {
			return CommandResult{}, fmt.Errorf("failed to fill pipe: %w", errors.Join(werr, cerr))
		}

		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	}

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
