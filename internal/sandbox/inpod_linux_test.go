// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os/exec"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRunFirstPassesOnTheCommandsStatus(t *testing.T) {
	for _, test := range []struct {
		script string
		want   int
	}{
		{"exit 0", 0},
		{"exit 7", 7},
		{"kill -TERM $$", 128 + int(unix.SIGTERM)},
	} {
		status, _, err := runFirst(exec.Command("sh", "-c", test.script))
		if err != nil || status != test.want {
			t.Errorf("%q: status %d, %v; want %d", test.script, status, err, test.want)
		}
	}
}

func TestRunFirstReapsOrphans(t *testing.T) {
	// The inner shell leaves a sleep behind and exits; the sleep, orphaned, comes to
	// runFirst as its subreaper, which must reap it when it ends.
	status, reaped, err := runFirst(exec.Command("sh", "-c", `sh -c "sleep 0.1 &"; sleep 0.5; exit 3`))
	if err != nil || status != 3 {
		t.Fatalf("status %d, %v; want 3", status, err)
	}
	if reaped < 1 {
		t.Errorf("reaped %d orphans, want at least 1", reaped)
	}
}

func TestRunFirstPassesOnSIGTERM(t *testing.T) {
	done := make(chan int, 1)
	go func() {
		status, _, _ := runFirst(exec.Command("sh", "-c", `trap "exit 42" TERM; while :; do sleep 0.05; done`))
		done <- status
	}()
	time.Sleep(300 * time.Millisecond)
	if err := unix.Kill(unix.Getpid(), unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-done:
		if status != 42 {
			t.Errorf("status %d, want 42 from the command's TERM trap", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the command never got SIGTERM")
	}
}

func TestConfigArgsParseBack(t *testing.T) {
	config := Config{Cwd: "/home/agent/work", Home: "/home/agent", ReadOnly: []string{"/home/agent/.agents"},
		ReadWrite: []string{"/home/agent/.claude"}, Env: []string{"A=1", "B=two words"},
		Command: []string{"claude", "--flag", "--"}}
	parsed, err := ParseArgs(config.Args())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, config) {
		t.Errorf("parsed back %+v\nwant %+v", parsed, config)
	}
}
