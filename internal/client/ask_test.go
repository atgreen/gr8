// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// safeBuffer is a terminal gr8 writes to from more than one goroutine.
type safeBuffer struct {
	mutex sync.Mutex
	bytes.Buffer
}

func (buffer *safeBuffer) Write(p []byte) (int, error) {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return buffer.Buffer.Write(p)
}

func (buffer *safeBuffer) String() string {
	buffer.mutex.Lock()
	defer buffer.mutex.Unlock()
	return buffer.Buffer.String()
}

func TestAQuestionTakesTheUsersKeysAndHoldsTheCommandsOutput(t *testing.T) {
	keys, typing := io.Pipe()
	screen := &safeBuffer{}
	redrawn := make(chan bool, 1)
	gate := newTerminalGate(keys, screen, func() (int, int) { return 80, 24 }, func() { redrawn <- true })
	// The command's stdin, as the exec stream reads it.
	command := make(chan string, 8)
	go func() {
		buffer := make([]byte, 64)
		for {
			n, err := gate.Read(buffer)
			if err != nil {
				return
			}
			command <- string(buffer[:n])
		}
	}()
	_, _ = typing.Write([]byte("ls\r"))
	if got := <-command; got != "ls\r" {
		t.Fatalf("the command got %q", got)
	}
	// The command is mid-screen: the question waits for its output to pause.
	_, _ = gate.Write([]byte("\x1b[3"))
	asked := time.Now()
	answers := make(chan byte)
	go func() { answers <- gate.Ask("claude wants pypi.org.", " [o/a/n]?", "oan", 'n') }()
	time.Sleep(20 * time.Millisecond)
	_, _ = gate.Write([]byte("1mred"))
	time.Sleep(200 * time.Millisecond)
	_, _ = gate.Write([]byte("output while asking"))
	_, _ = typing.Write([]byte("xA")) // x isn't an answer; A is, whatever its case
	if answer := <-answers; answer != 'a' {
		t.Errorf("answer = %q", answer)
	}
	<-redrawn
	text := screen.String()
	// The command's escape sequence came out whole, before gr8 wrote anything.
	if !strings.HasPrefix(text, "\x1b[31mred") {
		t.Errorf("gr8 wrote inside the command's output:\n%q", text)
	}
	if time.Since(asked) < quiet {
		t.Error("the question didn't wait for the output to pause")
	}
	// Cursor saved, bottom row, question; then the row cleared, cursor back, and the
	// held output after.
	question := "gr8: claude wants pypi.org. [o/a/n]?"
	want := "\x1b7\x1b[24;1H\x1b[2K" + questionStyle + question + strings.Repeat(" ", 79-len(question)) + "\x1b[0m" +
		"\x1b[24;1H\x1b[2K\x1b8" + titlePop + "output while asking"
	if !strings.HasSuffix(text, want) {
		t.Errorf("screen = %q\nwant it to end %q", text, want)
	}
	select {
	case got := <-command:
		t.Errorf("the answer reached the command as %q", got)
	default:
	}
	_, _ = typing.Write([]byte("q"))
	if got := <-command; got != "q" {
		t.Errorf("after the question, the command got %q", got)
	}
	typing.Close()
}

func TestTheUsersAnswerGoesIntoTheRunsPolicy(t *testing.T) {
	policy := AllowPolicy("gr8-alice", "gr8-claude-abcde", []string{"api.anthropic.com"})
	var decoded map[string]any
	raw, _ := json.Marshal(policy)
	_ = json.Unmarshal(raw, &decoded)
	decoded = WithRunAllowed(decoded, "pypi.org")
	decoded = WithRunAllowed(decoded, "pypi.org")
	out, _ := json.Marshal(decoded)
	text := string(out)
	if strings.Count(text, "pypi.org") != 1 || !strings.Contains(text, `"domainNames":["api.anthropic.com","pypi.org"]`) {
		t.Errorf("allowed hosts: %s", text)
	}
	// A no is a label the node reads, the same as gr8s computes (gr8-refuse-label).
	if label := RefuseLabel("Example.com"); label != "gr8s.io/refuse-a379a6f6eeafb9a5" {
		t.Errorf("RefuseLabel = %q", label)
	}
	if !strings.Contains(text, `"subject"`) || !strings.Contains(text, "gr8-alice") {
		t.Errorf("the policy lost its subject: %s", text)
	}
}

func TestAHostTheUserDecidedIsAskedOnceAndNotToldAgain(t *testing.T) {
	if host, ok := ParsePending([]byte(`{"pod":"p","verdict":"PENDING","reason":"POLICY","l7":{"type":"egress","host":"PyPI.org"}}`), "p"); !ok || host != "pypi.org" {
		t.Errorf("ParsePending = %q, %v", host, ok)
	}
	if _, ok := ParsePending([]byte(`{"pod":"q","verdict":"PENDING","l7":{"host":"pypi.org"}}`), "p"); ok {
		t.Error("another run's question was taken")
	}
	asked := make(chan string, 4)
	watch := &refusalWatch{counts: map[string]int{}, decided: map[string]bool{}, onPending: func(host string) { asked <- host },
		done: make(chan struct{}), cancel: func() {}}
	watch.read(strings.NewReader(strings.Join([]string{
		`{"pod":"p","verdict":"PENDING","reason":"POLICY","l7":{"type":"egress","host":"pypi.org"}}`,
		`{"pod":"p","verdict":"PENDING","reason":"POLICY","l7":{"type":"egress","host":"pypi.org"}}`,
		`{"pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"egress","host":"pypi.org"}}`,
		`{"pod":"p","verdict":"DROPPED","reason":"POLICY","l7":{"type":"dns","query":"other.example"}}`,
	}, "\n")), "p")
	close(watch.done)
	if host := <-asked; host != "pypi.org" {
		t.Errorf("asked about %q", host)
	}
	select {
	case host := <-asked:
		t.Errorf("asked again, about %q", host)
	case <-time.After(50 * time.Millisecond):
	}
	refusals := watch.Stop()
	if len(refusals) != 1 || refusals[0].Host != "other.example" {
		t.Errorf("the footer tells %v; a host the user answered for isn't told again", refusals)
	}
}

func TestWhenTheCommandEndsTheNextKeysGoToGr8sQuestion(t *testing.T) {
	keys, typing := io.Pipe()
	gate := newTerminalGate(keys, &safeBuffer{}, nil, nil)
	// The exec stream's reader, still waiting when the command ends.
	ended := make(chan error, 1)
	go func() {
		_, err := gate.Read(make([]byte, 16))
		ended <- err
	}()
	time.Sleep(20 * time.Millisecond)
	gate.Detach()
	if err := <-ended; err != io.EOF {
		t.Fatalf("the command's stdin didn't end: %v", err)
	}
	go func() { _, _ = typing.Write([]byte("y\n")) }()
	if !TerminalAsk(gate.After(), &safeBuffer{})("Allow them from now on?") {
		t.Error("the answer typed after the command ended was lost")
	}
	typing.Close()
}

func TestAQuestionFitsOneRowAndAlwaysShowsItsAnswers(t *testing.T) {
	for _, width := range []int{110, 60, 30} {
		gate := newTerminalGate(strings.NewReader(""), &safeBuffer{}, func() (int, int) { return width, 24 }, nil)
		screen := &safeBuffer{}
		gate.out = screen
		go func() { gate.answered <- 'n' }()
		gate.Ask("claude wants raw.githubusercontent.com, which its policy doesn't allow.", " Allow [o]nce, [a]lways, [n]o?", "oan", 'n')
		text := screen.String()
		start := strings.Index(text, questionStyle+"gr8:") + len(questionStyle)
		end := strings.Index(text[start:], "?")
		line := strings.ReplaceAll(text[start:start+end+1], "\x1b[0m", "")
		if len(line) > width-1 {
			t.Errorf("at width %d the question takes %d columns: %q", width, len(line), line)
		}
		if !strings.HasSuffix(line, "[n]o?") && !strings.HasSuffix(line, "[o/a/n]?") {
			t.Errorf("at width %d the answers were cut: %q", width, line)
		}
	}
}

func TestKeysTypedAfterAStreamBreaksGoToTheNextOne(t *testing.T) {
	keys, typing := io.Pipe()
	gate := newTerminalGate(keys, &safeBuffer{}, nil, nil)
	// The first stream's copier is still reading when its stream breaks.
	first, done := gate.Attempt()
	stale := make(chan error, 1)
	go func() {
		_, err := first.Read(make([]byte, 16))
		stale <- err
	}()
	time.Sleep(20 * time.Millisecond)
	done()
	if err := <-stale; err != io.EOF {
		t.Fatalf("the broken stream's reader got %v, want EOF", err)
	}
	second, _ := gate.Attempt()
	go func() { _, _ = typing.Write([]byte("\x03")) }()
	buffer := make([]byte, 16)
	if n, err := second.Read(buffer); err != nil || string(buffer[:n]) != "\x03" {
		t.Errorf("the next stream got %q, %v; the ^C was lost", buffer[:n], err)
	}
	typing.Close()
}

func TestAQuestionIsHardToMiss(t *testing.T) {
	// A question on the bottom row under a full-screen program went unnoticed in the
	// v0.1.0 walkthrough: it now fills its row in colour, rings the bell, and names
	// itself in the window title, which is put back after.
	keys, typing := io.Pipe()
	screen := &safeBuffer{}
	gate := newTerminalGate(keys, screen, func() (int, int) { return 80, 24 }, nil)
	go func() {
		buffer := make([]byte, 64)
		for {
			if _, err := gate.Read(buffer); err != nil {
				return
			}
		}
	}()
	answers := make(chan byte)
	go func() { answers <- gate.Ask("curl wants example.com\x1b]0;evil\a.", " [o/a/n]?", "oan", 'n') }()
	time.Sleep(150 * time.Millisecond)
	asking := screen.String()
	_, _ = typing.Write([]byte("o"))
	<-answers
	text := screen.String()
	for _, part := range []string{titlePush, "\x1b]0;gr8: curl wants example.com]0;evil. Answer in the terminal.\x1b\\", "\a", questionStyle} {
		if !strings.Contains(asking, part) {
			t.Errorf("while asking, the screen lacks %q:\n%q", part, asking)
		}
	}
	if strings.Contains(asking, titlePop) {
		t.Error("the title was put back before the answer")
	}
	if !strings.HasSuffix(text, titlePop) {
		t.Errorf("the title wasn't put back: %q", text)
	}
}

func TestAHostThatCouldRedrawTheQuestionIsNeverAskedAbout(t *testing.T) {
	// The sandbox names the host, in a TLS server name, a Host header or a DNS query
	// (podster-g4nm.16): control characters there could rewrite the question.
	for _, host := range []string{`evil.example\r\u001b[2Kpypi.org`, `pypi.org\u001b]0;x\u0007`, `a b.example`, `bad\nname`} {
		line := `{"pod":"p","verdict":"PENDING","reason":"POLICY","l7":{"type":"egress","host":"` + host + `"}}`
		if got, ok := ParsePending([]byte(line), "p"); ok {
			t.Errorf("ParsePending(%s) = %q; want no question", line, got)
		}
		if got, ok := ParseRefusal([]byte(strings.Replace(line, "PENDING", "DROPPED", 1)), "p"); ok {
			t.Errorf("ParseRefusal(%s) = %q; want nothing to show", line, got)
		}
	}
	for _, host := range []string{"pypi.org", "203.0.113.7", "[2001:db8::1]"} {
		line := `{"pod":"p","verdict":"PENDING","reason":"POLICY","l7":{"type":"egress","host":"` + host + `"}}`
		if got, ok := ParsePending([]byte(line), "p"); !ok || got != host {
			t.Errorf("ParsePending(%s) = %q, %v; want %q", line, got, ok, host)
		}
	}
}
