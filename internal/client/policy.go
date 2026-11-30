package client

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sigs.k8s.io/yaml"
)

// A gr8 Policy (podster-wv1w.14) is one file saying everything a command gets: the
// hosts it may reach, the credentials injected for it, what it gets in $HOME, its
// egress inspection, desktop and resources. gr8 turns it into resources scoped to
// the one run's Pod, which go when the run does.
//
// A policy in ~/.config/gr8/policies is trusted. One in the working directory is
// not, since the sandbox can write there: gr8 pins it by hash once approved, and
// shows what changed and asks again whenever it differs, so a command can't widen
// its own next run.

// PolicyAPIVersion and PolicyKind name a policy file's document.
const (
	PolicyAPIVersion = "gr8.gr8s.io/v1alpha1"
	PolicyKind       = "Policy"
)

// Policy is a gr8 policy file.
type Policy struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec PolicySpec `json:"spec"`
	// standIns are the stand-ins this run's value credentials hold, in order
	// (podster-wv1w.27), minted when the run reads the credentials.
	standIns []string
}

// PolicySpec is what a command gets.
type PolicySpec struct {
	Hosts []string `json:"hosts,omitempty"`
	// Refuse are hosts the user said not to ask about again: still refused, as
	// anything not in Hosts is, but without a question (podster-wjki).
	Refuse []string `json:"refuse,omitempty"`
	// Hide are files the command sees empty, as --hide names them.
	Hide        []string           `json:"hide,omitempty"`
	Credentials []PolicyCredential `json:"credentials,omitempty"`
	Home        struct {
		ReadWrite    []string `json:"readWrite,omitempty"`
		ReadOnly     []string `json:"readOnly,omitempty"`
		Placeholders []string `json:"placeholders,omitempty"`
	} `json:"home,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Egress    map[string]any    `json:"egress,omitempty"`
	Desktop   *PolicyDesktop    `json:"desktop,omitempty"`
	Resources struct {
		CPU    string `json:"cpu,omitempty"`
		Memory string `json:"memory,omitempty"`
	} `json:"resources,omitempty"`
	Run PolicyRun `json:"run,omitempty"`
}

// PolicyRun is what runs on the host, as the user and outside the sandbox, around
// the command: shell scripts written in the policy itself, so approving a project's
// policy approves their text (podster-q7bm).
type PolicyRun struct {
	// Before runs once the sandbox is ready, just before the command; when it fails,
	// the command doesn't run.
	Before string `json:"before,omitempty"`
	// After runs when the command exits, whatever its status, but not while it
	// goes on running in a session the user left.
	After string `json:"after,omitempty"`
}

// PolicyCredential is one credential the proxy injects into requests to Hosts.
type PolicyCredential struct {
	// From is where the real value is read on the host when the run starts:
	// env:NAME, or file:PATH, or file:PATH#key/path into a YAML or JSON file (keys
	// split on /, since they hold dots: github.com/oauth_token); or login:NAME, a
	// login stored with gr8 --login, with its own hosts and refresh.
	From     string   `json:"from"`
	Hosts    []string `json:"hosts"`
	Header   string   `json:"header,omitempty"`   // default authorization
	Template string   `json:"template,omitempty"` // default "Bearer {{ .Token }}"
	// Env names a variable the sandbox gets holding the credential's stand-in. The
	// proxy swaps the credential in only where a request carries that stand-in, in
	// any header or inside Basic auth, as the client wrote it.
	Env string `json:"env,omitempty"`
	// Prefix starts the stand-in, for a client that checks a token's shape (gho_).
	Prefix string `json:"prefix,omitempty"`
	// TTL ends the stand-in sooner than the run (a Go duration, such as 30m); past it
	// the proxy refuses a request carrying it.
	TTL string `json:"ttl,omitempty"`
	// Kind is clientCertificate for a client certificate the proxy presents on the
	// TLS handshake with Hosts (podster-wv1w.32): From holds its PEM chain, and the
	// key too unless KeyFrom names where the key is. The sandbox gets nothing; env,
	// prefix, ttl, paths and methods don't apply. Empty for a token.
	//
	// Kind sshKey is a key the proxy's SSH bastion logs in to Hosts with
	// (podster-wv1w.31): From holds it, KnownHostsFrom the hosts' known keys
	// (default file:~/.ssh/known_hosts), User who to log in as (the sandbox's
	// when empty), and Ports the hosts' SSH ports (22 when empty, podster-wv1w.36).
	// The sandbox gets nothing for it either.
	//
	// Kind signingKey is a key the sandbox signs its git commits with through the
	// node's agent (gr8s podster-0ii.4), never holding it: From holds it, and
	// Namespaces the signature namespaces it may sign in (git when empty). It is
	// for no host. The sandbox's git signs with it (gpg.format=ssh), so use a key
	// of its own, registered as a signing key: its commits then verify, and stay
	// distinguishable from yours.
	Kind           string   `json:"kind,omitempty"`
	KeyFrom        string   `json:"keyFrom,omitempty"`
	KnownHostsFrom string   `json:"knownHostsFrom,omitempty"`
	User           string   `json:"user,omitempty"`
	Ports          []int    `json:"ports,omitempty"`
	Namespaces     []string `json:"namespaces,omitempty"`
	// Paths and Methods narrow where the credential goes beyond Hosts: path
	// prefixes, or =PATH for one exact path, and HTTP methods; empty for any.
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// PolicyDesktop withholds what a command gets of the desktop by default.
type PolicyDesktop struct {
	Display *bool `json:"display,omitempty"`
	Audio   *bool `json:"audio,omitempty"`
	GPU     *bool `json:"gpu,omitempty"`
}

var (
	policyHost   = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	policyHeader = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	policyEnv    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	policyPrefix = regexp.MustCompile(`^[A-Za-z0-9_]{0,16}$`)
	policyMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)
	policyToken  = regexp.MustCompile(`\{\{\s*\.Token\s*\}\}`)
)

// ParsePolicy reads a policy file, refusing fields it doesn't know and anything
// it couldn't do as written.
func ParsePolicy(raw []byte) (Policy, error) {
	var policy Policy
	if err := yaml.UnmarshalStrict(raw, &policy); err != nil {
		return Policy{}, err
	}
	if policy.APIVersion != PolicyAPIVersion || policy.Kind != PolicyKind {
		return Policy{}, fmt.Errorf("not a %s %s", PolicyAPIVersion, PolicyKind)
	}
	spec := &policy.Spec
	for _, host := range spec.Hosts {
		if !policyHost.MatchString(host) {
			return Policy{}, fmt.Errorf("hosts: %q is not a hostname or *.hostname", host)
		}
	}
	signingKeys := 0
	for i := range spec.Credentials {
		credential := &spec.Credentials[i]
		if name, ok := strings.CutPrefix(credential.From, "login:"); ok {
			if !loginNameOK(name) {
				return Policy{}, fmt.Errorf("credentials[%d].from: %q names no login", i, credential.From)
			}
			continue
		}
		if !strings.HasPrefix(credential.From, "env:") && !strings.HasPrefix(credential.From, "file:") {
			return Policy{}, fmt.Errorf("credentials[%d].from: %q is not env:NAME, file:PATH or login:NAME", i, credential.From)
		}
		sourceOK := func(source string) bool {
			return source == "" || strings.HasPrefix(source, "env:") || strings.HasPrefix(source, "file:")
		}
		if credential.Kind != CredentialSigningKey && credential.Namespaces != nil {
			return Policy{}, fmt.Errorf("credentials[%d]: namespaces are for a signingKey", i)
		}
		switch credential.Kind {
		case "":
			if credential.KeyFrom != "" || credential.KnownHostsFrom != "" || credential.User != "" || credential.Ports != nil {
				return Policy{}, fmt.Errorf("credentials[%d]: keyFrom, knownHostsFrom, user and ports are for a clientCertificate or sshKey", i)
			}
		case CredentialSigningKey:
			// The node's agent signs with it for the sandbox: no host, header or
			// stand-in, and only the namespaces it names.
			if len(credential.Hosts) > 0 || credential.Env != "" || credential.Prefix != "" || credential.TTL != "" ||
				credential.Header != "" || credential.Template != "" || len(credential.Paths) > 0 ||
				len(credential.Methods) > 0 || credential.KeyFrom != "" || credential.KnownHostsFrom != "" ||
				credential.User != "" || credential.Ports != nil {
				return Policy{}, fmt.Errorf("credentials[%d]: a signingKey takes only from and namespaces: it is for no host", i)
			}
			if signingKeys++; signingKeys > 1 {
				return Policy{}, fmt.Errorf("credentials[%d]: a policy has one signingKey", i)
			}
			if credential.Namespaces != nil && len(credential.Namespaces) == 0 {
				return Policy{}, fmt.Errorf("credentials[%d].namespaces: lists no namespace", i)
			}
			for _, namespace := range credential.Namespaces {
				if !signatureNamespace.MatchString(namespace) {
					return Policy{}, fmt.Errorf("credentials[%d].namespaces: %q is not a signature namespace", i, namespace)
				}
			}
			continue
		case CredentialClientCertificate, CredentialSSHKey:
			// It goes on a handshake: nothing for the sandbox to hold, and nothing
			// narrower than the host to bind it to.
			if credential.Env != "" || credential.Prefix != "" || credential.TTL != "" || credential.Header != "" ||
				credential.Template != "" || len(credential.Paths) > 0 || len(credential.Methods) > 0 {
				return Policy{}, fmt.Errorf("credentials[%d]: a %s takes no env, prefix, ttl, header, template, paths or methods",
					i, credential.Kind)
			}
			if credential.Kind == CredentialClientCertificate &&
				(credential.KnownHostsFrom != "" || credential.User != "" || credential.Ports != nil) {
				return Policy{}, fmt.Errorf("credentials[%d]: knownHostsFrom, user and ports are for an sshKey", i)
			}
			if credential.Ports != nil && len(credential.Ports) == 0 {
				return Policy{}, fmt.Errorf("credentials[%d].ports: lists no port", i)
			}
			for j, port := range credential.Ports {
				if port < 1 || port > 65535 || slices.Contains(credential.Ports[:j], port) {
					return Policy{}, fmt.Errorf("credentials[%d].ports: %d is not a port, or is listed twice", i, port)
				}
			}
			if credential.Kind == CredentialSSHKey && credential.KeyFrom != "" {
				return Policy{}, fmt.Errorf("credentials[%d].keyFrom: an sshKey's from is its key", i)
			}
			if !sourceOK(credential.KeyFrom) || !sourceOK(credential.KnownHostsFrom) {
				return Policy{}, fmt.Errorf("credentials[%d]: keyFrom and knownHostsFrom are env:NAME or file:PATH", i)
			}
			if strings.ContainsFunc(credential.User, unicode.IsSpace) {
				return Policy{}, fmt.Errorf("credentials[%d].user: %q is not a user name", i, credential.User)
			}
		default:
			return Policy{}, fmt.Errorf("credentials[%d].kind: %q is not clientCertificate, sshKey or signingKey", i, credential.Kind)
		}
		if len(credential.Hosts) == 0 {
			return Policy{}, fmt.Errorf("credentials[%d] names no hosts to send it to", i)
		}
		for _, host := range credential.Hosts {
			if !policyHost.MatchString(host) {
				return Policy{}, fmt.Errorf("credentials[%d].hosts: %q is not a hostname", i, host)
			}
		}
		if !credential.carriesStandIn() {
			continue
		}
		if credential.Header == "" {
			credential.Header = "authorization"
		}
		if !policyHeader.MatchString(credential.Header) {
			return Policy{}, fmt.Errorf("credentials[%d].header: %q is not a header name", i, credential.Header)
		}
		if credential.Template == "" {
			credential.Template = "Bearer {{ .Token }}"
		}
		if !policyToken.MatchString(credential.Template) {
			return Policy{}, fmt.Errorf("credentials[%d].template must use {{ .Token }}", i)
		}
		if credential.Env != "" && !policyEnv.MatchString(credential.Env) {
			return Policy{}, fmt.Errorf("credentials[%d].env: %q is not a variable name", i, credential.Env)
		}
		for _, path := range credential.Paths {
			if !strings.HasPrefix(strings.TrimPrefix(path, "="), "/") {
				return Policy{}, fmt.Errorf("credentials[%d].paths: %q is not a path beginning with / (or =/ for an exact one)", i, path)
			}
		}
		for j, method := range credential.Methods {
			if !policyMethod.MatchString(strings.ToUpper(method)) {
				return Policy{}, fmt.Errorf("credentials[%d].methods: %q is not an HTTP method", i, method)
			}
			credential.Methods[j] = strings.ToUpper(method)
		}
		if !policyPrefix.MatchString(credential.Prefix) {
			return Policy{}, fmt.Errorf("credentials[%d].prefix: %q is not up to 16 letters, digits and _", i, credential.Prefix)
		}
		if credential.TTL != "" {
			if ttl, err := time.ParseDuration(credential.TTL); err != nil || ttl <= 0 {
				return Policy{}, fmt.Errorf("credentials[%d].ttl: %q is not a positive duration, such as 30m", i, credential.TTL)
			}
		}
	}
	for _, list := range [][]string{spec.Home.ReadWrite, spec.Home.ReadOnly, spec.Home.Placeholders} {
		for _, path := range list {
			if filepath.IsAbs(path) || path == "" || strings.Contains("/"+path+"/", "/../") {
				return Policy{}, fmt.Errorf("home: %q must be a path relative to $HOME, without ..", path)
			}
		}
	}
	for name := range spec.Env {
		if !policyEnv.MatchString(name) {
			return Policy{}, fmt.Errorf("env: %q is not a variable name", name)
		}
	}
	return policy, nil
}

// valueCredentials are the policy's credentials read from a source on the host, as
// opposed to stored logins.
func (spec PolicySpec) valueCredentials() []PolicyCredential {
	var out []PolicyCredential
	for _, credential := range spec.Credentials {
		if !strings.HasPrefix(credential.From, "login:") {
			out = append(out, credential)
		}
	}
	return out
}

// loginNames are the stored logins the policy's credentials name.
func (spec PolicySpec) loginNames() []string {
	var out []string
	for _, credential := range spec.Credentials {
		if name, ok := strings.CutPrefix(credential.From, "login:"); ok {
			out = append(out, name)
		}
	}
	return out
}

// The kinds of credential that go on a handshake, not in a header: a client
// certificate on TLS's, and a key on SSH's, through the proxy's bastion; and a
// key the node's agent signs with, for no host.
const (
	CredentialClientCertificate = "clientCertificate"
	CredentialSSHKey            = "sshKey"
	CredentialSigningKey        = "signingKey"
)

// signatureNamespace is an SSHSIG namespace: git, file, or a name@domain of one's own,
// as gr8s admits it.
var signatureNamespace = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9@._]*$`)

// carriesStandIn says whether the sandbox holds a stand-in for the credential: a
// token does; what goes on a handshake doesn't.
func (credential PolicyCredential) carriesStandIn() bool { return credential.Kind == "" }

// SSHKeyBundle splits an sshKey credential's value, its private key (PEM or
// OpenSSH) followed by known_hosts lines, for its kubernetes.io/ssh-auth Secret.
func SSHKeyBundle(bundle string) (key, knownHosts string, err error) {
	const footer = "PRIVATE KEY-----"
	first, _, _ := strings.Cut(bundle, "\n")
	endLine := strings.Index(bundle, "-----END ")
	if !strings.HasPrefix(first, "-----BEGIN ") || !strings.HasSuffix(first, footer) || endLine < 0 ||
		!strings.Contains(bundle[endLine:], footer) {
		return "", "", errors.New("needs a private key, PEM or OpenSSH")
	}
	end := endLine + strings.Index(bundle[endLine:], footer) + len(footer)
	return bundle[:end] + "\n", strings.TrimSpace(bundle[end:]) + "\n", nil
}

// ClientCertificatePEM splits a PEM bundle into its certificates and its one private
// key, for a kubernetes.io/tls Secret's tls.crt and tls.key.
func ClientCertificatePEM(bundle string) (certificates, key string, err error) {
	rest := []byte(bundle)
	var chain, keys []byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			chain = append(chain, pem.EncodeToMemory(block)...)
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			if keys != nil {
				return "", "", errors.New("more than one private key")
			}
			keys = pem.EncodeToMemory(block)
		}
	}
	if chain == nil || keys == nil {
		return "", "", errors.New("needs a PEM certificate and its private key")
	}
	return string(chain), string(keys), nil
}

// StandInPrefix starts what NewStandIn mints, after any shaping prefix: KeyFence's
// kf_ form (podster-wv1w.30), with gr8's own prefix so a real KeyFence token isn't
// taken for one.
const StandInPrefix = "gr8_"

// NewStandIn returns a fresh stand-in for one credential: prefix, StandInPrefix, and
// 32 random hex digits, which the proxy matches to the credential's Secret.
func NewStandIn(prefix string) string {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		panic(err)
	}
	return prefix + StandInPrefix + hex.EncodeToString(random)
}

// mintStandIns gives each of the policy's value credentials its stand-in.
func (policy *Policy) mintStandIns() {
	policy.standIns = nil
	for _, credential := range policy.Spec.valueCredentials() {
		standIn := ""
		if credential.carriesStandIn() {
			standIn = NewStandIn(credential.Prefix)
		}
		policy.standIns = append(policy.standIns, standIn)
	}
}

// standIn is the stand-in of the policy's i-th value credential.
func (policy *Policy) standIn(i int) string {
	if i < len(policy.standIns) {
		return policy.standIns[i]
	}
	return StandIn
}

// CredentialValue reads a credential's real value on the host from its source.
func CredentialValue(from, home string, getenv func(string) string) (string, error) {
	if name, ok := strings.CutPrefix(from, "env:"); ok {
		value := getenv(name)
		if value == "" {
			return "", fmt.Errorf("%s: $%s is empty", from, name)
		}
		return value, nil
	}
	path, keys, _ := strings.Cut(strings.TrimPrefix(from, "file:"), "#")
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		path = filepath.Join(home, rest)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: %w", from, err)
	}
	if keys == "" {
		value := strings.TrimSpace(string(raw))
		if value == "" {
			return "", fmt.Errorf("%s is empty", from)
		}
		return value, nil
	}
	var document any
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return "", fmt.Errorf("%s: %w", from, err)
	}
	for _, key := range strings.Split(keys, "/") {
		object, ok := document.(map[string]any)
		if !ok {
			return "", fmt.Errorf("%s: no %q", from, key)
		}
		document = object[key]
	}
	value, ok := document.(string)
	if !ok || value == "" {
		return "", fmt.Errorf("%s holds no string there", from)
	}
	return value, nil
}

// PolicyFile is where a command's policy was found, and whether it is trusted
// as it stands or must be approved.
type PolicyFile struct {
	Path    string
	Trusted bool
	// approved is the content this run read and the user approved. The sandbox can
	// write a working-directory policy, so gr8 edits these bytes, not the file as it
	// is later (podster-1gmg.1).
	approved []byte
}

// FindPolicy returns the policy for command: the one --policy names (a file, or a
// name in the config directory), else the config directory's command.yaml, else the
// working directory's .gr8/command.yaml; ok is false when there is none.
func FindPolicy(flag, command, home, cwd string) (file PolicyFile, ok bool, err error) {
	config := filepath.Join(home, ".config", "gr8", "policies")
	trusted := func(path string) PolicyFile {
		absolute, _ := filepath.Abs(path)
		// The sandbox may write the working directory; nothing there is trusted.
		return PolicyFile{Path: absolute, Trusted: !within(absolute, cwd)}
	}
	if flag != "" {
		path := flag
		if !strings.ContainsRune(flag, '/') && !strings.HasSuffix(flag, ".yaml") {
			path = filepath.Join(config, flag+".yaml")
		}
		if _, err := os.Stat(path); err != nil {
			return PolicyFile{}, false, fmt.Errorf("--policy %s: %w", flag, err)
		}
		return trusted(path), true, nil
	}
	name := filepath.Base(command) + ".yaml"
	for _, path := range []string{filepath.Join(config, name), filepath.Join(cwd, ".gr8", name)} {
		if _, err := os.Stat(path); err == nil {
			return trusted(path), true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return PolicyFile{}, false, err
		}
	}
	return PolicyFile{}, false, nil
}

func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// printable is text as a terminal should show it to someone deciding whether to
// trust it: a carriage return that doesn't end a line, other control characters and
// Unicode format characters (which reorder or hide text) are written as escapes, so
// none can draw one line over another (podster-1gmg.4).
func printable(text string) string {
	var out strings.Builder
	for _, r := range strings.ReplaceAll(text, "\r\n", "\n") {
		switch {
		case r == '\n' || r == '\t':
			out.WriteRune(r)
		case r == '\r':
			out.WriteString(`\r`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

// approvalRecord is where gr8 keeps the content of the working-directory policy at
// path that the user approved.
func approvalRecord(home, path string) string {
	sum := sha256.Sum256([]byte(path))
	return filepath.Join(home, ".config", "gr8", "approved", hex.EncodeToString(sum[:])+".yaml")
}

// ApprovePolicy returns raw if file may be used as it is: trusted, or the same as
// the last approved copy. Otherwise it shows ask what it would grant, or what
// changed since its approval, and records the approval if ask says yes.
func ApprovePolicy(file PolicyFile, raw []byte, home string, ask func(prompt string) bool) error {
	if file.Trusted {
		return nil
	}
	record := approvalRecord(home, file.Path)
	approved, err := os.ReadFile(record)
	switch {
	case err == nil && string(approved) == string(raw):
		return nil
	case err == nil:
		if !ask(fmt.Sprintf("%s changed since you approved it:\n%s\n%sUse it?", file.Path, printable(LineDiff(string(approved), string(raw))), runWarning(raw))) {
			return fmt.Errorf("%s changed and was not approved", file.Path)
		}
	case errors.Is(err, os.ErrNotExist):
		if !ask(fmt.Sprintf("%s is in the working directory, which the sandbox can write. It grants:\n%s\n%sUse it?", file.Path, printable(string(raw)), runWarning(raw))) {
			return fmt.Errorf("%s was not approved", file.Path)
		}
	default:
		return err
	}
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		return err
	}
	return os.WriteFile(record, raw, 0o600)
}

// LineDiff shows the lines of after that before lacks (+) and the reverse (-), in
// order, as a reviewer reads a changed policy.
func LineDiff(before, after string) string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	// Longest common subsequence, small enough for a policy file.
	table := make([][]int, len(a)+1)
	for i := range table {
		table[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				table[i][j] = table[i+1][j+1] + 1
			} else {
				table[i][j] = max(table[i+1][j], table[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j < len(b) && (i == len(a) || table[i][j+1] >= table[i+1][j]):
			fmt.Fprintf(&out, "+ %s\n", b[j])
			j++
		default:
			fmt.Fprintf(&out, "- %s\n", a[i])
			i++
		}
	}
	return out.String()
}

// TerminalAsk asks on the terminal, reading y or yes from in; anything else is no.
func TerminalAsk(in io.Reader, out io.Writer) func(string) bool {
	return func(prompt string) bool {
		fmt.Fprintf(out, "gr8: %s [y/N] ", prompt)
		line, _ := bufio.NewReader(in).ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		return answer == "y" || answer == "yes"
	}
}

// egressJSON is a policy's egress block as the SandboxProfile's spec.egress.
func (spec PolicySpec) egressJSON() map[string]any {
	if spec.Egress == nil {
		return nil
	}
	raw, _ := json.Marshal(spec.Egress)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}
