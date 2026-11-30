package client

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const examplePolicy = `apiVersion: gr8.gr8s.io/v1alpha1
kind: Policy
metadata: {name: claude}
spec:
  hosts: [api.anthropic.com, "*.githubusercontent.com"]
  credentials:
  - from: env:GITHUB_TOKEN
    hosts: [api.github.com, github.com]
    env: GH_TOKEN
  home:
    readWrite: [.claude, .claude.json]
    readOnly: [.config/gh]
  env: {EDITOR: vi}
  egress:
    enforcement: Audit
    binaries:
    - hosts: [api.github.com]
      paths: [/usr/bin/gh]
  desktop: {audio: false}
  resources: {cpu: "2", memory: 4Gi}
`

func TestParsePolicyReadsAndDefaults(t *testing.T) {
	policy, err := ParsePolicy([]byte(examplePolicy))
	if err != nil {
		t.Fatal(err)
	}
	credential := policy.Spec.Credentials[0]
	if credential.Header != "authorization" || credential.Template != "Bearer {{ .Token }}" {
		t.Errorf("defaults %+v", credential)
	}
	if policy.Spec.Egress["enforcement"] != "Audit" || policy.Spec.Resources.Memory != "4Gi" ||
		*policy.Spec.Desktop.Audio || policy.Spec.Desktop.Display != nil {
		t.Errorf("spec %+v", policy.Spec)
	}
	for name, bad := range map[string]string{
		"unknown field":    "spec: {hostz: [x]}",
		"wrong kind":       "kind: SandboxProfile",
		"bad host":         "spec: {hosts: [\"https://x\"]}",
		"bad source":       "spec: {credentials: [{from: \"vault:x\", hosts: [a.b]}]}",
		"no hosts":         "spec: {credentials: [{from: \"env:X\"}]}",
		"no token":         "spec: {credentials: [{from: \"env:X\", hosts: [a.b], template: \"Bearer x\"}]}",
		"climbing home":    "spec: {home: {readOnly: [../other]}}",
		"absolute home":    "spec: {home: {readWrite: [/etc]}}",
		"bad header":       "spec: {credentials: [{from: \"env:X\", hosts: [a.b], header: \"a b\"}]}",
		"bad env variable": "spec: {env: {\"A-B\": x}}",
	} {
		document := "apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\n" + bad + "\n"
		if strings.HasPrefix(bad, "kind:") {
			document = "apiVersion: gr8.gr8s.io/v1alpha1\n" + bad + "\n"
		}
		if _, err := ParsePolicy([]byte(document)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCredentialValueReadsItsSource(t *testing.T) {
	home := t.TempDir()
	env := func(name string) string { return map[string]string{"TOKEN": "t0k"}[name] }
	if got, err := CredentialValue("env:TOKEN", home, env); err != nil || got != "t0k" {
		t.Errorf("env: %q %v", got, err)
	}
	if _, err := CredentialValue("env:MISSING", home, env); err == nil {
		t.Error("an empty variable was accepted")
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(home, ".config", "gh"), 0o700))
	must(os.WriteFile(filepath.Join(home, ".config", "gh", "hosts.yml"),
		[]byte("github.com:\n  oauth_token: gho_real\n  user: u\n"), 0o600))
	must(os.WriteFile(filepath.Join(home, "key"), []byte("sk-real\n"), 0o600))
	if got, err := CredentialValue("file:~/.config/gh/hosts.yml#github.com/oauth_token", home, env); err != nil || got != "gho_real" {
		t.Errorf("yaml path: %q %v", got, err)
	}
	if got, err := CredentialValue("file:"+filepath.Join(home, "key"), home, env); err != nil || got != "sk-real" {
		t.Errorf("whole file: %q %v", got, err)
	}
	if _, err := CredentialValue("file:~/.config/gh/hosts.yml#github.com/nothing", home, env); err == nil {
		t.Error("a missing key was accepted")
	}
}

func TestFindPolicyTrustsOnlyWhatTheSandboxCantWrite(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	config := filepath.Join(home, ".config", "gr8", "policies")
	write := func(path string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(examplePolicy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, found, err := FindPolicy("", "/usr/bin/claude", home, cwd); found || err != nil {
		t.Fatalf("found %v %v without a policy", found, err)
	}
	write(filepath.Join(cwd, ".gr8", "claude.yaml"))
	if file, _, _ := FindPolicy("", "/usr/bin/claude", home, cwd); file.Trusted {
		t.Errorf("a project policy was trusted: %+v", file)
	}
	write(filepath.Join(config, "claude.yaml"))
	if file, _, _ := FindPolicy("", "claude", home, cwd); !file.Trusted || !strings.HasPrefix(file.Path, config) {
		t.Errorf("the config directory's wasn't chosen: %+v", file)
	}
	write(filepath.Join(config, "review.yaml"))
	if file, _, _ := FindPolicy("review", "claude", home, cwd); filepath.Base(file.Path) != "review.yaml" || !file.Trusted {
		t.Errorf("--policy review: %+v", file)
	}
	if _, _, err := FindPolicy("absent", "claude", home, cwd); err == nil {
		t.Error("a missing --policy was accepted")
	}
}

func TestApprovePolicyPinsAProjectPolicy(t *testing.T) {
	home := t.TempDir()
	file := PolicyFile{Path: "/work/.gr8/claude.yaml"}
	var prompts []string
	answer := false
	ask := func(prompt string) bool { prompts = append(prompts, prompt); return answer }
	if err := ApprovePolicy(PolicyFile{Path: "/x", Trusted: true}, []byte("a"), home, ask); err != nil || prompts != nil {
		t.Fatalf("a trusted policy was questioned: %v %v", err, prompts)
	}
	if err := ApprovePolicy(file, []byte("hosts: [a]\n"), home, ask); err == nil {
		t.Error("a refused policy was used")
	}
	answer = true
	if err := ApprovePolicy(file, []byte("hosts: [a]\n"), home, ask); err != nil {
		t.Fatal(err)
	}
	prompts = nil
	if err := ApprovePolicy(file, []byte("hosts: [a]\n"), home, ask); err != nil || prompts != nil {
		t.Errorf("an approved policy was asked about again: %v %v", err, prompts)
	}
	// Changed (say, by the sandbox): asked again, with what changed.
	answer = false
	if err := ApprovePolicy(file, []byte("hosts: [a, pastebin.com]\n"), home, ask); err == nil {
		t.Error("a changed policy was used without approval")
	}
	if len(prompts) != 1 || !strings.Contains(prompts[0], "+ hosts: [a, pastebin.com]") || !strings.Contains(prompts[0], "- hosts: [a]") {
		t.Errorf("prompt %q", prompts)
	}
}

func TestAPolicyGrantsItsHomeEnvAndStandIns(t *testing.T) {
	policy, err := ParsePolicy([]byte(examplePolicy))
	if err != nil {
		t.Fatal(err)
	}
	grant := policy.withGrant(Grant{ReadOnly: []string{"/h/.gitconfig"}, Env: map[string]string{"A": "1"}}, "/h")
	if !reflect.DeepEqual(grant.ReadOnly, []string{"/h/.gitconfig", "/h/.config/gh"}) ||
		!reflect.DeepEqual(grant.ReadWrite, []string{"/h/.claude", "/h/.claude.json"}) {
		t.Errorf("paths %+v", grant)
	}
	if !reflect.DeepEqual(grant.Env, map[string]string{"A": "1", "EDITOR": "vi", "GH_TOKEN": StandIn}) {
		t.Errorf("env %v", grant.Env)
	}
}

func TestLoadPolicyFoldsHostsDesktopAndResourcesIntoOptions(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	config := filepath.Join(home, ".config", "gr8", "policies")
	if err := os.MkdirAll(config, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "claude.yaml"), []byte(examplePolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_TOKEN", "ghp_real")
	options := Options{Command: []string{"claude"}, CPU: "8"}
	policy, values, err := loadPolicy(&options, home, cwd)
	if err != nil || policy == nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(values, []string{"ghp_real"}) {
		t.Errorf("values %v", values)
	}
	if !reflect.DeepEqual(options.Allow, []string{"api.github.com", "github.com", "api.anthropic.com", "*.githubusercontent.com"}) {
		t.Errorf("allow %v", options.Allow)
	}
	// A flag wins; the policy fills what no flag says.
	if options.CPU != "8" || options.Memory != "4Gi" || !options.NoAudio || options.NoDisplay {
		t.Errorf("options %+v", options)
	}
}

func TestEachCredentialGetsItsOwnStandIn(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {from: env:A, hosts: [a.example], env: A_TOKEN, prefix: gho_}\n" +
		"  - {from: env:B, hosts: [a.example], env: B_TOKEN}\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy.mintStandIns()
	grant := policy.withGrant(Grant{}, "/h")
	a, b := grant.Env["A_TOKEN"], grant.Env["B_TOKEN"]
	if !strings.HasPrefix(a, "gho_"+StandInPrefix) || !strings.HasPrefix(b, StandInPrefix) || a == b ||
		!regexp.MustCompile(`^gr8_[0-9a-f]{32}$`).MatchString(b) {
		t.Errorf("stand-ins %q %q", a, b)
	}
	if !reflect.DeepEqual(policy.standIns, []string{a, b}) {
		t.Errorf("recorded %v", policy.standIns)
	}
	if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {from: env:A, hosts: [a.example], prefix: \"x y\"}\n")); err == nil {
		t.Error("a bad prefix was accepted")
	}
}

func TestAStandInMayEndBeforeTheRun(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {from: env:A, hosts: [a.example], ttl: 90m}\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 23, 0, 0, 0, time.FixedZone("EST", -5*3600))
	if got := StandInExpiry(policy.Spec.Credentials[0].TTL, now); got != "2026-12-01T05:30:00Z" {
		t.Errorf("expiry %q", got)
	}
	if StandInExpiry("", now) != "" {
		t.Error("no ttl must mean no expiry")
	}
	for _, bad := range []string{"ttl: soon", "ttl: 0s", "ttl: -5m"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
			"  - {from: env:A, hosts: [h.example], " + bad + "}\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestACredentialMayBeBoundToPathsAndMethods(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {from: env:A, hosts: [api.github.com], paths: [/repos/atgreen/, =/user], methods: [get, POST]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	rule := RunSecurityProfile("gr8", "p", policy.Spec.valueCredentials())["spec"].(map[string]any)["rules"].([]any)[0]
	match := rule.(map[string]any)["match"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(match["paths"], []any{map[string]any{"type": "Prefix", "value": "/repos/atgreen/"},
		map[string]any{"type": "Exact", "value": "/user"}}) || !reflect.DeepEqual(match["methods"], []any{"GET", "POST"}) {
		t.Errorf("match %v", match)
	}
	for _, bad := range []string{"paths: [repos]", "paths: [\"=user\"]", "methods: [\"GE T\"]"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
			"  - {from: env:A, hosts: [h.example], " + bad + "}\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestAClientCertificateGoesOnTheHandshake(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {kind: clientCertificate, from: file:~/me.crt, keyFrom: file:~/me.key, hosts: [mtls.example]}\n" +
		"  - {from: env:A, hosts: [a.example], env: A_TOKEN}\n"))
	if err != nil {
		t.Fatal(err)
	}
	// The sandbox holds nothing for it: no stand-in, no variable.
	policy.mintStandIns()
	if policy.standIns[0] != "" || policy.standIns[1] == "" {
		t.Errorf("stand-ins %q", policy.standIns)
	}
	if env := policy.withGrant(Grant{}, "/h").Env; len(env) != 1 || env["A_TOKEN"] == "" {
		t.Errorf("env %v", env)
	}
	rule := RunSecurityProfile("gr8", "p", policy.Spec.valueCredentials())["spec"].(map[string]any)["rules"].([]any)[0]
	transformation := rule.(map[string]any)["actions"].(map[string]any)["tokenTransformation"].(map[string]any)
	if transformation["type"] != "ClientCertificate" || transformation["apiKey"] != nil ||
		!reflect.DeepEqual(transformation["credentialRef"], map[string]any{"secret": map[string]any{"name": "p-credential-0"}}) {
		t.Errorf("rule %v", rule)
	}
	// Its Secret is kubernetes.io/tls, the chain and key split from the bundle.
	certificate := "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
	key := "-----BEGIN EC PRIVATE KEY-----\nBAUG\n-----END EC PRIVATE KEY-----\n"
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "gr8"}}
	secret, err := credentialSecret(pod, 0, policy.Spec.Credentials[0], certificate+certificate+"\n"+key, "", time.Now())
	if err != nil || secret.Type != corev1.SecretTypeTLS || secret.StringData["tls.crt"] != certificate+certificate ||
		secret.StringData["tls.key"] != key || secret.Annotations != nil {
		t.Errorf("secret %+v %v", secret, err)
	}
	for _, bundle := range []string{certificate, key, certificate + key + key, "not pem"} {
		if _, _, err := ClientCertificatePEM(bundle); err == nil {
			t.Errorf("%q was accepted", bundle)
		}
	}
	for _, bad := range []string{"kind: clientCertificate, env: X", "kind: clientCertificate, paths: [/a]",
		"kind: clientCertificate, ttl: 5m", "kind: clientCertificate, prefix: x_", "kind: clientCertificate, keyFrom: me.key",
		"keyFrom: file:me.key", "kind: hsm", "kind: clientCertificate, user: git"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
			"  - {from: file:me.crt, hosts: [h.example], " + bad + "}\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestAnSSHKeyGoesToTheBastion(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {kind: sshKey, from: file:~/.ssh/id_ed25519, hosts: [github.com], user: git}\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy.mintStandIns()
	if policy.standIns[0] != "" || len(policy.withGrant(Grant{}, "/h").Env) != 0 {
		t.Errorf("the sandbox holds something for an SSH key: %q", policy.standIns)
	}
	rule := RunSecurityProfile("gr8", "p", policy.Spec.valueCredentials())["spec"].(map[string]any)["rules"].([]any)[0]
	transformation := rule.(map[string]any)["actions"].(map[string]any)["tokenTransformation"].(map[string]any)
	match := rule.(map[string]any)["match"].([]any)[0].(map[string]any)
	if transformation["type"] != "SSHKey" || !reflect.DeepEqual(transformation["sshKey"], map[string]any{"user": "git"}) ||
		match["schemes"] != nil || !reflect.DeepEqual(match["domains"], []any{"github.com"}) {
		t.Errorf("rule %v", rule)
	}
	// Its Secret is kubernetes.io/ssh-auth: the key, and the known keys after it.
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
	known := "github.com ssh-ed25519 AAAAC3Nz\n"
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "gr8"}}
	secret, err := credentialSecret(pod, 0, policy.Spec.Credentials[0], key+"\n"+known, "", time.Now())
	if err != nil || secret.Type != corev1.SecretTypeSSHAuth || secret.StringData["ssh-privatekey"] != key ||
		secret.StringData["known_hosts"] != known {
		t.Errorf("secret %+v %v", secret, err)
	}
	for _, bundle := range []string{known, "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n" + known} {
		if _, _, err := SSHKeyBundle(bundle); err == nil {
			t.Errorf("%q was accepted", bundle)
		}
	}
	for _, bad := range []string{"env: X", "paths: [/a]", "keyFrom: file:k", "user: \"a b\"", "knownHostsFrom: hosts"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
			"  - {kind: sshKey, from: file:k, hosts: [h.example], " + bad + "}\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	for _, bad := range []string{"{from: env:A, hosts: [h.example], user: git}",
		"{from: env:A, hosts: [h.example], ports: [22]}",
		"{kind: clientCertificate, from: file:c, hosts: [h.example], ports: [443]}"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n  - " +
			bad + "\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestAnSSHKeyMayNameItsPorts(t *testing.T) {
	// podster-wv1w.36: GitHub's SSH also answers on ssh.github.com:443.
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {kind: sshKey, from: file:k, hosts: [ssh.github.com], ports: [443, 22]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	rule := RunSecurityProfile("gr8", "p", policy.Spec.valueCredentials())["spec"].(map[string]any)["rules"].([]any)[0]
	transformation := rule.(map[string]any)["actions"].(map[string]any)["tokenTransformation"].(map[string]any)
	if !reflect.DeepEqual(transformation["sshKey"], map[string]any{"ports": []any{443, 22}}) {
		t.Errorf("sshKey %v", transformation["sshKey"])
	}
	for _, bad := range []string{"[0]", "[65536]", "[22, 22]", "[]"} {
		if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
			"  - {kind: sshKey, from: file:k, hosts: [h.example], ports: " + bad + "}\n")); err == nil {
			t.Errorf("ports %s was accepted", bad)
		}
	}
}
