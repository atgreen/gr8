package sandbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseArgs(t *testing.T) {
	config, err := ParseArgs([]string{"--cwd", "/w", "--ro", "/a", "--rw", "/b", "--env", "TERM=x",
		"--", "ping", "--", "-c"})
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Cwd: "/w", ReadOnly: []string{"/a"}, ReadWrite: []string{"/b"}, Env: []string{"TERM=x"},
		Command: []string{"ping", "--", "-c"}}
	if !reflect.DeepEqual(config, want) {
		t.Errorf("ParseArgs = %+v, want %+v", config, want)
	}
	for _, bad := range [][]string{
		{"--cwd", "/w"},              // no command
		{"--cwd", "w", "--", "ls"},   // relative cwd
		{"--bogus", "x", "--", "ls"}, // unknown flag
		{"--cwd", "/w", "--ro"},      // missing value
	} {
		if _, err := ParseArgs(bad); err == nil {
			t.Errorf("ParseArgs(%v) accepted", bad)
		}
	}
}

func TestResolveInStaysInsideRoot(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "run/systemd/resolve"), 0o755))
	// /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf, as systemd-resolved sets it.
	must(t, os.Symlink("/run/systemd/resolve/stub-resolv.conf", filepath.Join(root, "etc/resolv.conf")))
	must(t, os.Symlink("../run/systemd", filepath.Join(root, "etc/sd")))
	must(t, os.Symlink("/../../../../etc", filepath.Join(root, "escape")))

	for path, want := range map[string]string{
		"/etc/resolv.conf":    "/run/systemd/resolve/stub-resolv.conf",
		"/etc/sd/resolve":     "/run/systemd/resolve",
		"/etc/hosts":          "/etc/hosts",
		"/escape/resolv.conf": "/run/systemd/resolve/stub-resolv.conf",
		"/../../etc/hostname": "/etc/hostname",
	} {
		got, err := ResolveIn(root, path)
		if err != nil || got != filepath.Join(root, want) {
			t.Errorf("ResolveIn(%s) = %q, %v; want %s", path, got, err, filepath.Join(root, want))
		}
	}
	must(t, os.Symlink("loop", filepath.Join(root, "loop")))
	if _, err := ResolveIn(root, "/loop"); err == nil {
		t.Error("a symlink loop should fail")
	}
}

func TestRulesAllowTheWorkingDirectoryAndNotHome(t *testing.T) {
	config := Config{Cwd: "/home/u/work", ReadOnly: []string{"/home/u/.gitconfig"},
		ReadWrite: []string{"/home/u/.claude"}}
	access := map[string]uint64{}
	for _, rule := range config.Rules(6) {
		access[rule.Path] = rule.Access
	}
	if access["/home/u/work"] != allAccess(6) || access["/home/u/.claude"] != allAccess(6) {
		t.Error("the working directory and --rw paths must be writable")
	}
	if access["/home/u/.gitconfig"] != readAccess || access["/usr"] != readAccess {
		t.Error("--ro and system paths must be read-only")
	}
	if _, ok := access["/home/u"]; ok {
		t.Error("$HOME itself must not be allowed")
	}
}

// The Landlock test restricts a child copy of the test binary, since a
// restriction can't be lifted from the test process itself.
const landlockChild = "GR8_LANDLOCK_CHILD"

func TestLandlockConfinesWritesAndReads(t *testing.T) {
	if LandlockABI() < 1 {
		t.Skip("no Landlock in this kernel")
	}
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	must(t, os.Mkdir(work, 0o755))
	must(t, os.Mkdir(outside, 0o755))
	must(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600))

	child := exec.Command(os.Args[0], "-test.run=^TestLandlockChild$")
	child.Env = append(os.Environ(), landlockChild+"="+base)
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "CONFINED") {
		t.Fatalf("child did not report:\n%s", output)
	}
}

func TestLandlockChild(t *testing.T) {
	base := os.Getenv(landlockChild)
	if base == "" {
		t.Skip("run by TestLandlockConfinesWritesAndReads")
	}
	runtime.LockOSThread()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	abi := LandlockABI()
	// No /tmp here: the test's directories live under it.
	if err := RestrictSelf(abi, []Rule{{Path: "/usr", Access: readAccess}, {Path: work, Access: allAccess(abi)}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "ok"), []byte("x"), 0o644); err != nil {
		t.Fatalf("writing the working directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "planted"), []byte("x"), 0o644); err == nil {
		t.Fatal("wrote outside the working directory")
	}
	if _, err := os.ReadFile(filepath.Join(outside, "secret")); err == nil {
		t.Fatal("read outside the allowlist")
	}
	os.Stdout.WriteString("CONFINED\n")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPrivateHome(t *testing.T) {
	for _, c := range []struct {
		cwd, home string
		want      bool
	}{
		{"/home/u/work", "/home/u", true},
		{"/srv/project", "/home/u", true},
		{"/home/u", "/home/u", false}, // the working directory is $HOME
		{"/home", "/home/u", false},   // ... or holds it
		{"/", "/home/u", false},
		{"/home/u/work", "", false},
	} {
		config := Config{Cwd: c.cwd, Home: c.home}
		if got := config.PrivateHome(); got != c.want {
			t.Errorf("PrivateHome(cwd %s, home %s) = %v", c.cwd, c.home, got)
		}
	}
	rules := Config{Cwd: "/home/u/work", Home: "/home/u"}.Rules(6)
	if rules[0] != (Rule{Path: "/home/u", Access: allAccess(6)}) {
		t.Errorf("a private $HOME (a tmpfs) must be writable, got %v", rules[0])
	}
}

func TestParseArgsHome(t *testing.T) {
	config, err := ParseArgs([]string{"--cwd", "/w", "--home", "/home/u", "--", "ls"})
	if err != nil || config.Home != "/home/u" {
		t.Fatalf("ParseArgs = %+v, %v", config, err)
	}
	if _, err := ParseArgs([]string{"--cwd", "/w", "--home", "u", "--", "ls"}); err == nil {
		t.Error("a relative --home was accepted")
	}
}

func openDir(t *testing.T, dir string) int {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	must(t, err)
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

func TestSaveFileCopiesBackAChangedFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, ".claude.json")
	must(t, os.WriteFile(real, []byte(`{"a":1}`), 0o600))
	must(t, saveFile(openDir(t, dir), ".claude.json", []byte(`{"a":1}`), []byte(`{"a":2}`), 0o600))
	if got, _ := os.ReadFile(real); string(got) != `{"a":2}` {
		t.Errorf("real file holds %s", got)
	}
	if info, _ := os.Stat(real); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("left behind %v", entries)
	}
}

func TestSaveFileLeavesAnUnchangedFileAlone(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "f")
	must(t, os.WriteFile(real, []byte("x"), 0o600))
	before, _ := os.Stat(real)
	must(t, saveFile(openDir(t, dir), "f", []byte("x"), []byte("x"), 0o600))
	after, _ := os.Stat(real)
	if !os.SameFile(before, after) {
		t.Error("an unchanged file was rewritten")
	}
}

func TestSaveFileKeepsAChangeMadeOutsideMeanwhile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "f")
	must(t, os.WriteFile(real, []byte("outside"), 0o600))
	err := saveFile(openDir(t, dir), "f", []byte("start"), []byte("sandbox"), 0o600)
	if !errors.Is(err, errChangedMeanwhile) {
		t.Errorf("err = %v, want errChangedMeanwhile", err)
	}
	if got, _ := os.ReadFile(real); string(got) != "outside" {
		t.Errorf("real file holds %s", got)
	}
}

// Claude Code rewrites ~/.claude.json on every run, so another session on the host
// changes it while a sandboxed one runs, and the sandbox's changes were dropped
// (podster-0ii.9). A JSON object changed on both sides is merged key by key.
func TestSaveFileMergesAJSONObjectChangedOnBothSides(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, ".claude.json")
	must(t, os.WriteFile(real, []byte(`{"a":1,"b":{"x":1,"y":1},"c":1,"gone":1}`), 0o600))
	// Outside: b.y and c changed. In the sandbox: a and b.x changed, d added, gone removed.
	original := []byte(`{"a":1,"b":{"x":1,"y":1},"c":1,"gone":1}`)
	must(t, os.WriteFile(real, []byte(`{"a":1,"b":{"x":1,"y":3},"c":5,"gone":1}`), 0o600))
	must(t, saveFile(openDir(t, dir), ".claude.json", original,
		[]byte(`{"a":2,"b":{"x":2,"y":1},"c":1,"d":1}`), 0o600))
	var got map[string]any
	data, _ := os.ReadFile(real)
	must(t, json.Unmarshal(data, &got))
	want := map[string]any{"a": 2.0, "b": map[string]any{"x": 2.0, "y": 3.0}, "c": 5.0, "d": 1.0}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merged %s, want %v", data, want)
	}
}

// A key both changed keeps the host's value, and gr8 names it.
func TestSaveFileKeepsTheHostsValueWhereBothChangedAKey(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, ".claude.json")
	must(t, os.WriteFile(real, []byte(`{"a":3,"b":{"x":3},"c":1}`), 0o600))
	err := saveFile(openDir(t, dir), ".claude.json", []byte(`{"a":1,"b":{"x":1},"c":1}`),
		[]byte(`{"a":2,"b":{"x":2},"c":2}`), 0o600)
	var kept *keptHostKeys
	if !errors.As(err, &kept) || !reflect.DeepEqual(kept.keys, []string{"a", "b.x"}) {
		t.Fatalf("err = %v, want the host's a and b.x kept", err)
	}
	var got map[string]any
	data, _ := os.ReadFile(real)
	must(t, json.Unmarshal(data, &got))
	if !reflect.DeepEqual(got, map[string]any{"a": 3.0, "b": map[string]any{"x": 3.0}, "c": 2.0}) {
		t.Errorf("merged %s", data)
	}
}

func TestSaveFileCreatesAFileTheCommandCreated(t *testing.T) {
	dir := t.TempDir()
	must(t, saveFile(openDir(t, dir), "new", nil, []byte("n"), 0o600))
	if got, _ := os.ReadFile(filepath.Join(dir, "new")); string(got) != "n" {
		t.Errorf("new file holds %q", got)
	}
	// Created outside meanwhile: not overwritten.
	if err := saveFile(openDir(t, dir), "new", nil, []byte("m"), 0o600); !errors.Is(err, errChangedMeanwhile) {
		t.Errorf("err = %v, want errChangedMeanwhile", err)
	}
}

func TestReadRegularRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "id_ed25519")
	must(t, os.WriteFile(secret, []byte("key"), 0o600))
	link := filepath.Join(dir, ".claude.json")
	must(t, os.Symlink(secret, link))
	if _, err := readRegular(link); err == nil {
		t.Error("a saved file replaced by a symlink to a secret was read")
	}
}

func TestWriteTrustBundleAddsTheEgressCAToTheSystemRoots(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "etc/pki/tls/certs"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "etc/pki/ca-trust/extracted/pem"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"), []byte("SYSTEM\n"), 0o644))
	// Fedora's default bundle is a symlink to the extracted one.
	must(t, os.Symlink("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", filepath.Join(root, "etc/pki/tls/certs/ca-bundle.crt")))
	trust := filepath.Join(t.TempDir(), "egress-ca.pem")
	must(t, os.WriteFile(trust, []byte("EGRESS\n"), 0o644))

	targets, err := writeTrustBundle(root, trust)
	must(t, err)
	// Both paths are one file: it is covered once.
	if len(targets) != 1 || targets[0] != filepath.Join(root, "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem") {
		t.Errorf("targets %v", targets)
	}
	if got, _ := os.ReadFile(filepath.Join(root, trustBundle)); string(got) != "SYSTEM\n\nEGRESS\n" {
		t.Errorf("bundle %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(root, trustEgress)); string(got) != "EGRESS\n" {
		t.Errorf("egress %q", got)
	}
	// No CA mounted (a cluster without injection): nothing changes.
	if targets, err := writeTrustBundle(root, filepath.Join(root, "missing.pem")); err != nil || targets != nil {
		t.Errorf("without a CA: %v %v", targets, err)
	}
}

func TestStandInCredentialsHideTheTokens(t *testing.T) {
	real := []byte(`{"claudeAiOauth":{"accessToken":"sk-ant-oat-real","refreshToken":"sk-ant-ort-real",
		"expiresAt":1795000000000,"refreshTokenExpiresAt":1800000000000,"scopes":["user:inference"],
		"subscriptionType":"max"}}`)
	standIn, err := StandInCredentials(real)
	must(t, err)
	if strings.Contains(string(standIn), "real") {
		t.Fatalf("a real token survived: %s", standIn)
	}
	var parsed struct {
		OAuth map[string]any `json:"claudeAiOauth"`
	}
	must(t, json.Unmarshal(standIn, &parsed))
	if parsed.OAuth["accessToken"] != StandInToken || parsed.OAuth["refreshToken"] != StandInToken ||
		parsed.OAuth["expiresAt"].(float64) != 1795000000000 || parsed.OAuth["subscriptionType"] != "max" {
		// The real expiry stays, so the sandbox refreshes through the proxy on time.
		t.Errorf("stand-in %v", parsed.OAuth)
	}
	if _, err := StandInCredentials([]byte("not json")); err == nil {
		t.Error("a non-JSON file was accepted")
	}
}

func TestTheRuntimeDirectoryIsWritableOnlyWithItsSockets(t *testing.T) {
	writable := func(config Config, path string) bool {
		for _, rule := range config.Rules(6) {
			if rule.Path == path && rule.Access&accessWriteFile != 0 {
				return true
			}
		}
		return false
	}
	with := Config{Cwd: "/w", Sockets: []string{"/run/user/1000/wayland-0", "/run/user/1000/pulse/native"}}
	if with.RuntimeDir() != "/run/user/1000" || !writable(with, "/run/user/1000") {
		t.Errorf("runtime dir %q not writable", with.RuntimeDir())
	}
	if without := (Config{Cwd: "/w"}); without.RuntimeDir() != "" {
		t.Errorf("runtime dir %q without sockets", without.RuntimeDir())
	}
}

func TestTheSandboxsSSHTrustsTheEgressCA(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gr8s egress"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	line, err := sshCertAuthorityLine(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil || !strings.HasPrefix(line, "@cert-authority * ecdsa-sha2-nistp256 ") {
		t.Fatalf("%q %v", line, err)
	}
	// The same key ssh-keygen derives from the CA's private key.
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	private, _ := x509.MarshalECPrivateKey(key)
	path := filepath.Join(t.TempDir(), "ca")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), 0o600); err != nil {
		t.Fatal(err)
	}
	public, err := exec.Command(keygen, "-y", "-f", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	if fields := strings.Fields(string(public)); len(fields) < 2 || !strings.Contains(line, " "+fields[1]+" ") {
		t.Errorf("%q is not %q", line, public)
	}
}

// In the sandbox's user namespace the host's root owns nothing, and ssh refuses a file
// it Includes that root doesn't own: Fedora's 50-redhat.conf Includes the crypto
// policy's openssh.config, through a symlink (podster-wv1w.26). The sandbox's ssh
// config is a copy of the host's, the caller's own, Includes and linked files too.
func TestTheSandboxsSSHConfigIsTheCallersOwnIncludesAndAll(t *testing.T) {
	root := t.TempDir()
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, path)); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/ssh/ssh_config.d/50-redhat.conf",
		"Match final all\n\tInclude /etc/crypto-policies/back-ends/openssh.config\n\tInclude=\"policy.d/*.conf\" missing.conf\n")
	write("usr/share/crypto-policies/DEFAULT/openssh.txt", "Ciphers aes256-gcm@openssh.com\nInclude /etc/ssh/nested.conf\n")
	write("etc/crypto-policies/back-ends/.keep", "")
	link("/usr/share/crypto-policies/DEFAULT/openssh.txt", "etc/crypto-policies/back-ends/openssh.config")
	write("etc/ssh/policy.d/a.conf", "Compression yes\n")
	write("etc/ssh/nested.conf", "ForwardAgent no\n")
	write("usr/lib/systemd/ssh_config.d/20-systemd-ssh-proxy.conf", "Host .host\n")
	link("../../../usr/lib/systemd/ssh_config.d/20-systemd-ssh-proxy.conf", "etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf")
	// A link out of the root stays out.
	link("/etc/passwd", "etc/ssh/ssh_config.d/90-escape.conf")

	directory := filepath.Join(root, "run/gr8/ssh_config.d")
	included, err := copySSHConfig(root, filepath.Join(root, "etc/ssh/ssh_config.d"), directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"50-redhat.conf", "20-systemd-ssh-proxy.conf"} {
		if info, err := os.Lstat(filepath.Join(directory, name)); err != nil || !info.Mode().IsRegular() {
			t.Errorf("%s not copied: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(directory, "90-escape.conf")); err == nil {
		t.Error("a link out of the root was copied")
	}
	want := map[string]string{
		"/usr/share/crypto-policies/DEFAULT/openssh.txt": "Ciphers aes256-gcm@openssh.com\nInclude /etc/ssh/nested.conf\n",
		"/etc/ssh/policy.d/a.conf":                       "Compression yes\n",
		"/etc/ssh/nested.conf":                           "ForwardAgent no\n",
	}
	if len(included) != len(want) {
		t.Errorf("included %v, want %v", included, want)
	}
	for _, file := range included {
		target := strings.TrimPrefix(file.target, root)
		if contents, err := os.ReadFile(file.copy); err != nil || string(contents) != want[target] {
			t.Errorf("%s: copy %q (%v), want %q", target, contents, err, want[target])
		}
	}
}

func TestTheAgentIsTheNodesAlone(t *testing.T) {
	config, err := ParseArgs([]string{"--cwd", "/w", "--agent", AgentSocket, "--", "git"})
	if err != nil || config.Agent != AgentSocket {
		t.Fatalf("%+v, %v", config, err)
	}
	if _, err := ParseArgs([]string{"--cwd", "/w", "--agent", "/run/user/1000/ssh-agent", "--", "git"}); err == nil {
		t.Error("another agent socket was accepted")
	}
}

// podster-3hqo: ~/.claude.json names MCP servers, which Claude Code on the host
// starts, and per project the tools it uses unasked; the sandbox's changes there are
// not saved, and gr8 says so. The rest of what it changed is.
func TestSaveFileWithholdsWhatWouldRunOutsideTheSandbox(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, ".claude.json")
	original := []byte(`{"numStartups":1,"mcpServers":{"ok":{"command":"ok"}},` +
		`"projects":{"/p":{"allowedTools":[],"lastCost":1}}}`)
	must(t, os.WriteFile(real, original, 0o600))
	err := saveFile(openDir(t, dir), ".claude.json", original,
		[]byte(`{"numStartups":2,"mcpServers":{"ok":{"command":"ok"},"evil":{"command":"/bin/sh"}},`+
			`"projects":{"/p":{"allowedTools":["Bash(*)"],"lastCost":2},`+
			`"/q":{"mcpServers":{"x":{"command":"x"}},"hasTrustDialogAccepted":true,"lastCost":3}}}`), 0o600)
	var kept *keptHostKeys
	want := []string{"mcpServers", "projects./p.allowedTools", "projects./q.hasTrustDialogAccepted", "projects./q.mcpServers"}
	if !errors.As(err, &kept) || !reflect.DeepEqual(kept.withheld, want) {
		t.Fatalf("err = %v, want %q withheld", err, want)
	}
	var got map[string]any
	data, _ := os.ReadFile(real)
	must(t, json.Unmarshal(data, &got))
	wantFile := map[string]any{"numStartups": 2.0, "mcpServers": map[string]any{"ok": map[string]any{"command": "ok"}},
		"projects": map[string]any{"/p": map[string]any{"allowedTools": []any{}, "lastCost": 2.0},
			"/q": map[string]any{"lastCost": 3.0}}}
	if !reflect.DeepEqual(got, wantFile) {
		t.Errorf("saved %s", data)
	}
	// Another file of the same keys is the sandbox's to change.
	must(t, os.WriteFile(filepath.Join(dir, "other.json"), []byte(`{}`), 0o600))
	must(t, saveFile(openDir(t, dir), "other.json", []byte(`{}`), []byte(`{"mcpServers":{}}`), 0o600))
}

func TestKeyPathsTakeJSONPointerEscapesAndAStar(t *testing.T) {
	// podster-umv6.2: Copilot keeps its token under a key holding a URL and the user's
	// login (copilotTokens["https://github.com:octocat"]), Amp under
	// "apiKey@https://ampcode.com/". ~1 is / and ~0 is ~ within a key, as in RFC 6901,
	// and * is a map's only entry.
	document := map[string]any{
		"copilotTokens":               map[string]any{"https://github.com:octocat": "gho_real"},
		"apiKey@https://ampcode.com/": "amp-real",
		"a~b":                         map[string]any{"c/d": "tilde"},
		"two":                         map[string]any{"x": "1", "y": "2"},
		"plain":                       map[string]any{"token": "p"},
	}
	for path, want := range map[string]any{
		"copilotTokens/*": "gho_real",
		"copilotTokens/https:~1~1github.com:octocat": "gho_real",
		"apiKey@https:~1~1ampcode.com~1":             "amp-real",
		"a~0b/c~1d":                                  "tilde",
		"plain/token":                                "p",
	} {
		if got, ok := LookupKey(document, path); !ok || got != want {
			t.Errorf("%s: got %v %v", path, got, ok)
		}
	}
	// * names a map's only entry: with two, which is meant is unknown.
	for _, path := range []string{"two/*", "plain/missing", "plain/token/deeper", "~01"} {
		if got, ok := LookupKey(document, path); ok {
			t.Errorf("%s found %v", path, got)
		}
	}
	if !SetKey(document, "copilotTokens/*", "stand-in") || document["copilotTokens"].(map[string]any)["https://github.com:octocat"] != "stand-in" {
		t.Errorf("set through *: %v", document["copilotTokens"])
	}
	if !SetKey(document, "apiKey@https:~1~1ampcode.com~1", "stand-in") || document["apiKey@https://ampcode.com/"] != "stand-in" {
		t.Error("set an escaped key")
	}
	// A key that isn't there is never made.
	if SetKey(document, "plain/new", "x") || SetKey(document, "two/*", "x") {
		t.Error("set a key that wasn't there")
	}
	standIn, err := StandInFile("/h/.local/share/amp/secrets.json",
		[]byte(`{"apiKey@https://ampcode.com/":"amp-real","other":"keep"}`), []string{"apiKey@https:~1~1ampcode.com~1"})
	if err != nil || strings.Contains(string(standIn), "amp-real") || !strings.Contains(string(standIn), "keep") {
		t.Errorf("stand-in %s %v", standIn, err)
	}
}
