// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	yaml "go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
	"k8s.io/client-go/kubernetes"
)

// Refusal is a host the node's egress policy kept a run from, and how often.
type Refusal struct {
	Host  string
	Count int
}

// ProgramRefusal is a host the policy allows, refused to a program it doesn't let reach
// it (egress.binaries), and how often.
type ProgramRefusal struct {
	Host    string
	Program string
	OnlyBy  string // the programs that may reach Host, as the rule names them
	Count   int
}

// ParseProgramRefusal reads one flow event and returns the program refusal it is, when
// the node refused POD's program a host the policy allows other programs.
func ParseProgramRefusal(line []byte, pod string) (ProgramRefusal, bool) {
	host, ok := ParseRefusal(line, pod)
	if !ok {
		return ProgramRefusal{}, false
	}
	var flow struct {
		L7 struct {
			Rule    string `json:"rule"`
			Process string `json:"process"`
		} `json:"l7"`
	}
	if json.Unmarshal(line, &flow) != nil || flow.L7.Process == "" {
		return ProgramRefusal{}, false
	}
	// "github.com may be reached only by /usr/bin/git, /usr/libexec/git-core/*, not
	// /usr/bin/curl under ..."
	_, onlyBy, found := strings.Cut(flow.L7.Rule, " may be reached only by ")
	if !found {
		return ProgramRefusal{}, false
	}
	onlyBy, _, _ = strings.Cut(onlyBy, ", not ")
	return ProgramRefusal{Host: host, Program: printableLine(flow.L7.Process), OnlyBy: printableLine(onlyBy)}, true
}

// flowHost is a host a flow event names, as gr8 shows and asks about it: lowercased,
// without a trailing dot, and only when it is a hostname or an address. The sandbox
// chooses what it names, in a TLS server name, a Host header or a DNS query, so a
// name holding a terminal's control characters could redraw the question it is
// asked about (podster-g4nm.16); such a name is never shown, and so never allowed.
func flowHost(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if policyHost.MatchString(host) || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return host, true
	}
	return "", false
}

// printableLine is printable for text shown within one line: a newline or tab the
// sandbox put in a program's path is shown escaped too.
func printableLine(text string) string {
	return strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(printable(text))
}

// ParseRefusal reads one flow event, a JSON line from the flows API, and returns the
// host it refused POD, when it is a refusal by policy of a name lookup or connection.
func ParseRefusal(line []byte, pod string) (string, bool) {
	var flow struct {
		Pod     string `json:"pod"`
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
		L7      struct {
			Type  string `json:"type"`
			Query string `json:"query"`
			Host  string `json:"host"`
		} `json:"l7"`
	}
	if json.Unmarshal(line, &flow) != nil || flow.Pod != pod || flow.Verdict != "DROPPED" || flow.Reason != "POLICY" {
		return "", false
	}
	host := ""
	switch flow.L7.Type {
	case "dns":
		host = flow.L7.Query
	case "egress":
		host = flow.L7.Host
	}
	return flowHost(host)
}

// flowBefore says whether the flow event in line happened before since. A watch
// starts with the recent history, and a run's Pod can carry an earlier run's name
// there: a new user's gr8 claude reported api.anthropic.com refused 3 times, from
// before its policy allowed it, every run after.
func flowBefore(line []byte, since time.Time) bool {
	at, _ := flowStamp(line)
	return !at.IsZero() && at.Before(since)
}

// flowStamp is when the flow event in line happened, or zero, and on which node.
func flowStamp(line []byte) (time.Time, string) {
	var flow struct {
		Time time.Time `json:"time"`
		Node string    `json:"node"`
	}
	if json.Unmarshal(line, &flow) != nil {
		return time.Time{}, ""
	}
	return flow.Time, flow.Node
}

// refusalWatch collects what the node refuses a run's Pod while it runs, and passes on
// each host it holds a connection to for the user to decide.
type refusalWatch struct {
	mutex     sync.Mutex
	counts    map[string]int
	order     []string
	decided   map[string]bool // hosts the user answered for, asked once and not told again
	reached   map[string]int  // hosts the run connected to, for its history
	programs  []ProgramRefusal
	received  time.Time // when the last event from node arrived
	latest    time.Time // the time of the latest event from node, as it wrote it
	node      string    // the run's node: others' events say nothing of its replay
	onPending func(host string)
	since     time.Time // a watch replays recent flows, some from earlier runs
	cancel    context.CancelFunc
	done      chan struct{}
}

// watchRefusals follows the flow events of pod, on node, in namespace until Stop. onPending, when
// given, is called (on its own goroutine) once for each host the node holds pod's
// connection to while its user decides.
func watchRefusals(ctx context.Context, clientset kubernetes.Interface, namespace, node, pod string,
	onPending func(host string)) *refusalWatch {
	ctx, cancel := context.WithCancel(ctx)
	watch := &refusalWatch{counts: map[string]int{}, decided: map[string]bool{}, reached: map[string]int{}, onPending: onPending,
		since: time.Now().Add(-time.Second), node: node, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(watch.done)
		stream, err := clientset.Discovery().RESTClient().Get().
			AbsPath("/apis/gr8s.io/v1/namespaces", namespace, "flows").Param("watch", "true").Stream(ctx)
		if err != nil {
			return
		}
		defer stream.Close()
		watch.read(stream, pod)
	}()
	return watch
}

func (watch *refusalWatch) read(stream io.Reader, pod string) {
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if at, node := flowStamp(scanner.Bytes()); watch.node == "" || node == watch.node {
			watch.mutex.Lock()
			watch.received = time.Now()
			if at.After(watch.latest) {
				watch.latest = at
			}
			watch.mutex.Unlock()
		}
		if flowBefore(scanner.Bytes(), watch.since) {
			continue
		}
		if host, ok := ParsePending(scanner.Bytes(), pod); ok && watch.onPending != nil {
			watch.mutex.Lock()
			first := !watch.decided[host]
			watch.decided[host] = true
			watch.mutex.Unlock()
			if first {
				go watch.onPending(host)
			}
			continue
		}
		if host, ok := ParseReached(scanner.Bytes(), pod); ok {
			watch.mutex.Lock()
			if watch.reached == nil {
				watch.reached = map[string]int{}
			}
			watch.reached[host]++
			watch.mutex.Unlock()
			continue
		}
		if refusal, ok := ParseProgramRefusal(scanner.Bytes(), pod); ok {
			watch.mutex.Lock()
			watch.countProgram(refusal)
			watch.mutex.Unlock()
			continue
		}
		if host, ok := ParseRefusal(scanner.Bytes(), pod); ok {
			watch.mutex.Lock()
			if watch.counts[host] == 0 {
				watch.order = append(watch.order, host)
			}
			watch.counts[host]++
			watch.mutex.Unlock()
		}
	}
}

// Stop ends the watch once it has caught up with the run, and returns what was
// refused, in the order it first was.
func (watch *refusalWatch) Stop() []Refusal {
	watch.waitToCatchUp(time.Now(), 50*time.Millisecond)
	watch.cancel()
	<-watch.done
	watch.mutex.Lock()
	defer watch.mutex.Unlock()
	var refusals []Refusal
	for _, host := range watch.order {
		if !watch.decided[host] {
			refusals = append(refusals, Refusal{host, watch.counts[host]})
		}
	}
	return refusals
}

// A watch replays the namespace's recent events before new ones, and the replay can
// take seconds to begin and to finish: a command that ends within it has its own
// events still to come (curl refused in under a second reported nothing). So Stop
// waits for the run's node's stream to reach ended, or to go quiet after its replay.
// Each node replays on its own, so another node's new events don't count.
const (
	catchUpAtLeast = 1500 * time.Millisecond // for the node's last events to arrive
	catchUpQuiet   = 1200 * time.Millisecond // a replay pauses up to ~0.85 s for the node's window
	catchUpSilent  = 4 * time.Second         // a stream that never spoke
	catchUpAtMost  = 8 * time.Second
)

// waitToCatchUp waits, checking every tick, until the watch has an event from ended
// on, or has gone quiet, or ends.
func (watch *refusalWatch) waitToCatchUp(ended time.Time, tick time.Duration) {
	for {
		watch.mutex.Lock()
		caughtUp := !watch.latest.Before(ended)
		received := watch.received
		watch.mutex.Unlock()
		waited := time.Since(ended)
		switch {
		case caughtUp, waited >= catchUpAtMost:
			return
		case received.IsZero() && waited >= catchUpSilent:
			return
		case !received.IsZero() && waited >= catchUpAtLeast && time.Since(received) >= catchUpQuiet:
			return
		}
		select {
		case <-watch.done:
			return
		case <-time.After(tick):
		}
	}
}

func (watch *refusalWatch) countProgram(refusal ProgramRefusal) {
	for i := range watch.programs {
		if watch.programs[i].Host == refusal.Host && watch.programs[i].Program == refusal.Program {
			watch.programs[i].Count++
			return
		}
	}
	refusal.Count = 1
	watch.programs = append(watch.programs, refusal)
}

// ProgramRefusals is what the run's programs were refused, after Stop.
func (watch *refusalWatch) ProgramRefusals() []ProgramRefusal {
	watch.mutex.Lock()
	defer watch.mutex.Unlock()
	return slices.Clone(watch.programs)
}

// ProgramRefusalFooter is what gr8 prints when a run's programs were refused hosts the
// policy allows others. Adding the host to the policy wouldn't help, so it says which
// programs may reach it instead.
func ProgramRefusalFooter(refusals []ProgramRefusal) string {
	var out strings.Builder
	for _, refusal := range refusals {
		times := ""
		if refusal.Count > 1 {
			times = fmt.Sprintf(" (%d times)", refusal.Count)
		}
		fmt.Fprintf(&out, "gr8: the policy refused %s to %s%s: only %s may reach it\n",
			refusal.Host, refusal.Program, times, refusal.OnlyBy)
	}
	return out.String()
}

// RefusalFooter is what gr8 prints when a run is refused hosts.
func RefusalFooter(refusals []Refusal) string {
	var out strings.Builder
	fmt.Fprintln(&out, "gr8: the sandbox's policy refused:")
	for _, refusal := range refusals {
		times := ""
		if refusal.Count > 1 {
			times = fmt.Sprintf(" (%d times)", refusal.Count)
		}
		fmt.Fprintf(&out, "gr8:   %s%s\n", refusal.Host, times)
	}
	return out.String()
}

// AddHostsToPolicy returns the policy RAW with HOSTS appended to spec.hosts, keeping
// its comments and layout; hosts it already names are left out.
func AddHostsToPolicy(raw []byte, hosts []string) ([]byte, error) {
	return addToPolicyList(raw, "hosts", hosts)
}

// AddRefusedToPolicy is AddHostsToPolicy for spec.refuse.
func AddRefusedToPolicy(raw []byte, hosts []string) ([]byte, error) {
	return addToPolicyList(raw, "refuse", hosts)
}

func addToPolicyList(raw []byte, list string, hosts []string) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the policy is not a YAML mapping")
	}
	_, spec := mappingValue(document.Content[0], "spec", yaml.MappingNode)
	key, items := mappingValue(spec, list, yaml.SequenceNode)
	if items.Kind != yaml.SequenceNode {
		// An empty "hosts:" is null, not a list: make it one.
		items.Kind, items.Tag, items.Value, items.Style = yaml.SequenceNode, "", "", 0
	}
	// A block list reads one host to a line, as an edited file should; a comment
	// on the line of a flow list moves to its key's line.
	if items.Style&yaml.FlowStyle != 0 && items.LineComment != "" && key.LineComment == "" {
		key.LineComment, items.LineComment = items.LineComment, ""
	}
	items.Style = 0
	var have []string
	for _, item := range items.Content {
		have = append(have, item.Value)
	}
	for _, host := range hosts {
		if !slices.Contains(have, host) {
			items.Content = append(items.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: host})
			have = append(have, host)
		}
	}
	var out strings.Builder
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

// mappingValue is MAPPING's key node for KEY and its value, added as an empty node of
// KIND when missing.
func mappingValue(mapping *yaml.Node, key string, kind yaml.Kind) (*yaml.Node, *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i], mapping.Content[i+1]
		}
	}
	name, value := &yaml.Node{Kind: yaml.ScalarNode, Value: key}, &yaml.Node{Kind: kind}
	mapping.Content = append(mapping.Content, name, value)
	return name, value
}

// NewPolicy is a policy for command allowing hosts and nothing else.
func NewPolicy(command string, hosts []string) []byte {
	var out strings.Builder
	fmt.Fprintf(&out, "apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\nspec:\n  hosts:\n", PolicyAPIVersion, PolicyKind, command)
	for _, host := range hosts {
		fmt.Fprintf(&out, "    - %s\n", host)
	}
	return []byte(out.String())
}

// offerToAllow prints what the run was refused and, when ask says yes, adds it to the
// policy the run used (file), or to a new one for command in ~/.config/gr8/policies.
func offerToAllow(refusals []Refusal, file *PolicyFile, command, home string, ask func(string) bool) {
	if len(refusals) == 0 {
		return
	}
	fmt.Fprint(os.Stderr, RefusalFooter(refusals))
	hosts := make([]string, len(refusals))
	for i, refusal := range refusals {
		hosts[i] = refusal.Host
	}
	path := filepath.Join(home, ".config", "gr8", "policies", filepath.Base(command)+".yaml")
	if file != nil {
		path = file.Path
	}
	if ask == nil {
		fmt.Fprintf(os.Stderr, "gr8: to allow them, add them to %s or pass --allow\n", path)
		return
	}
	if !ask(fmt.Sprintf("Allow them from now on, in %s?", path)) {
		return
	}
	if err := allowInPolicy(hosts, file, command, home); err != nil {
		fmt.Fprintf(os.Stderr, "gr8: %s: %v\n", path, err)
		return
	}
	fmt.Fprintf(os.Stderr, "gr8: %s now allows %s\n", path, strings.Join(hosts, ", "))
}

// allowInPolicy adds hosts to the policy the run used (file), or to a new one for
// command in ~/.config/gr8/policies.
func allowInPolicy(hosts []string, file *PolicyFile, command, home string) error {
	return addToPolicy(hosts, file, command, home, AddHostsToPolicy, NewPolicy)
}

// refuseInPolicy is allowInPolicy for hosts not to ask about again.
func refuseInPolicy(hosts []string, file *PolicyFile, command, home string) error {
	return addToPolicy(hosts, file, command, home, AddRefusedToPolicy, func(command string, hosts []string) []byte {
		var out strings.Builder
		fmt.Fprintf(&out, "apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\nspec:\n  refuse:\n", PolicyAPIVersion, PolicyKind, command)
		for _, host := range hosts {
			fmt.Fprintf(&out, "    - %s\n", host)
		}
		return []byte(out.String())
	})
}

func addToPolicy(hosts []string, file *PolicyFile, command, home string,
	add func([]byte, []string) ([]byte, error), create func(string, []string) []byte) error {
	path := filepath.Join(home, ".config", "gr8", "policies", filepath.Base(command)+".yaml")
	if file != nil {
		path = file.Path
	}
	raw, err := os.ReadFile(path)
	if file != nil && !file.Trusted {
		// The sandbox can write this file: edit what the user approved, and only while
		// the file still holds it, or the edit would approve the sandbox's changes too.
		switch {
		case file.approved == nil:
			return fmt.Errorf("%s wasn't approved for this run, so it isn't changed", path)
		case err != nil:
			return err
		case !bytes.Equal(raw, file.approved):
			return fmt.Errorf("%s changed during the run, so it isn't changed now; the next run asks about it", path)
		}
		raw = file.approved
	}
	var updated []byte
	switch {
	case err == nil:
		updated, err = add(raw, hosts)
	case errors.Is(err, os.ErrNotExist) && file == nil:
		updated, err = create(filepath.Base(command), hosts), nil
	}
	if err == nil {
		_, err = ParsePolicy(updated)
	}
	if err == nil {
		err = writePolicy(path, updated, file, home)
	}
	if err == nil && file != nil {
		file.approved = updated
	}
	return err
}

// writePolicy replaces path with raw. A working-directory policy is approved by its
// content (ApprovePolicy); the user just made this change, so it is approved with it.
func writePolicy(path string, raw []byte, file *PolicyFile, home string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// The user's own config directory may be a link; a working directory's .gr8,
	// which the sandbox can write, must not be.
	if err := replaceFile(filepath.Dir(path), filepath.Base(path), raw, file == nil || file.Trusted); err != nil {
		return err
	}
	if file == nil || file.Trusted {
		return nil
	}
	record := approvalRecord(home, file.Path)
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		return err
	}
	return os.WriteFile(record, raw, 0o600)
}

// temporarySuffix ends the name of replaceFile's temporary file; a variable so a test
// can know the name ahead.
var temporarySuffix = randomSuffix

// replaceFile replaces name in dir with raw, atomically, through dir held open, and
// follows no link the sandbox could have planted (podster-1gmg.3): not the temporary
// file, which must be new, and not dir itself unless followDir.
func replaceFile(dir, name string, raw []byte, followDir bool) error {
	flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	if !followDir {
		flags |= unix.O_NOFOLLOW
	}
	dirFD, err := unix.Open(dir, flags, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer unix.Close(dirFD)
	temporary := "." + name + "." + temporarySuffix()
	fd, err := unix.Openat(dirFD, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(dir, temporary), err)
	}
	out := os.NewFile(uintptr(fd), temporary)
	_, err = out.Write(raw)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = unix.Renameat(dirFD, temporary, dirFD, name)
	}
	if err != nil {
		_ = unix.Unlinkat(dirFD, temporary, 0)
		return fmt.Errorf("%s: %w", filepath.Join(dir, name), err)
	}
	return nil
}

// refusedBy says whether one of patterns, as spec.refuse holds them, names host: a
// host itself, or *.domain for the hosts below domain.
func refusedBy(patterns []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pattern := range patterns {
		pattern = strings.ToLower(pattern)
		if pattern == host || (strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:])) {
			return true
		}
	}
	return false
}

// notRefusedBy are the refusals for hosts patterns doesn't name: those the user
// said not to ask about aren't offered again at the end of a run either.
func notRefusedBy(patterns []string, refusals []Refusal) []Refusal {
	var kept []Refusal
	for _, refusal := range refusals {
		if !refusedBy(patterns, refusal.Host) {
			kept = append(kept, refusal)
		}
	}
	return kept
}

// ParseReached returns the host of a connection the node let pod make.
func ParseReached(line []byte, pod string) (string, bool) {
	var flow struct {
		Pod     string `json:"pod"`
		Verdict string `json:"verdict"`
		L7      struct {
			Type string `json:"type"`
			Host string `json:"host"`
		} `json:"l7"`
	}
	if json.Unmarshal(line, &flow) != nil || flow.Pod != pod || flow.Verdict != "FORWARDED" || flow.L7.Type != "egress" ||
		flow.L7.Host == "" {
		return "", false
	}
	return flowHost(flow.L7.Host)
}

// Reached are the hosts the run connected to and how often; call it after Stop.
func (watch *refusalWatch) Reached() map[string]int {
	watch.mutex.Lock()
	defer watch.mutex.Unlock()
	reached := map[string]int{}
	for host, count := range watch.reached {
		reached[host] = count
	}
	return reached
}
