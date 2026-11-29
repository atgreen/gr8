// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	utilruntime "k8s.io/apimachinery/pkg/util/runtime"

	"github.com/atgreen/gr8/internal/sandbox"
)

func TestARunsEndingResizeIsNotReported(t *testing.T) {
	var reported []string
	handlers := quietRunEnd([]utilruntime.ErrorHandler{
		func(_ context.Context, err error, msg string, _ ...interface{}) {
			reported = append(reported, fmt.Sprintf("%s: %v", msg, err))
		},
	})
	handle := func(err error, msg string) {
		for _, h := range handlers {
			h(context.Background(), err, msg)
		}
	}
	handle(io.EOF, resizeFailed)
	handle(fmt.Errorf("writing: %w", io.EOF), resizeFailed)
	handle(errors.New("connection reset"), resizeFailed)
	handle(io.EOF, "something else")
	want := []string{resizeFailed + ": connection reset", "something else: EOF"}
	if fmt.Sprint(reported) != fmt.Sprint(want) {
		t.Errorf("reported %q, want %q", reported, want)
	}
}

func TestARelayEndsAsTheSessionSays(t *testing.T) {
	late := errors.New("Interactive operation was not found")
	cases := []struct {
		name      string
		relayErr  error
		status    int
		statusErr error
		done      bool
		code      int
		err       error
	}{
		{"finished cleanly", nil, 3, nil, true, 3, nil},
		{"finished, but the node failed a late input", late, 0, nil, true, 0, nil},
		{"sandbox gone", late, sandbox.ExitSessionGone, nil, true, 0, errSessionGone},
		{"still running after a break", late, sandbox.ExitSessionRunning, nil, false, 0, late},
		{"unreachable", late, 0, io.EOF, false, 0, late},
		{"relay ended, status unreachable", nil, 0, io.EOF, false, 0, io.EOF},
	}
	for _, c := range cases {
		done, code, err := afterRelay(c.relayErr, c.status, c.statusErr)
		if done != c.done || code != c.code || !errors.Is(err, c.err) {
			t.Errorf("%s: got %v %d %v, want %v %d %v", c.name, done, code, err, c.done, c.code, c.err)
		}
	}
}
