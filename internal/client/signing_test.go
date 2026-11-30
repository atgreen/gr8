package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/atgreen/gr8/internal/sandbox"
)

func signingPolicy(credential string) (Policy, error) {
	return ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n  - " +
		credential + "\n"))
}

func TestASigningKeyIsForTheNodesAgent(t *testing.T) {
	// gr8s podster-0ii.4: no host, no stand-in; a rule of type SigningKey with no match.
	policy, err := signingPolicy("{kind: signingKey, from: file:~/.ssh/gr8_signing, namespaces: [git]}")
	if err != nil {
		t.Fatal(err)
	}
	policy.mintStandIns()
	if policy.standIns[0] != "" || len(policy.withGrant(Grant{}, "/h").Env) != 0 {
		t.Errorf("the sandbox holds something for a signing key: %q", policy.standIns)
	}
	rule := RunSecurityProfile("gr8", "p", policy.Spec.valueCredentials())["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	transformation := rule["actions"].(map[string]any)["tokenTransformation"].(map[string]any)
	if _, ok := rule["match"]; ok {
		t.Errorf("a signing key's rule matches %v", rule["match"])
	}
	if transformation["type"] != "SigningKey" ||
		!reflect.DeepEqual(transformation["signingKey"], map[string]any{"namespaces": []any{"git"}}) ||
		!reflect.DeepEqual(transformation["credentialRef"], map[string]any{"secret": map[string]any{"name": "p-credential-0"}}) {
		t.Errorf("rule %v", rule)
	}
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "gr8"}}
	secret, err := credentialSecret(pod, 0, policy.Spec.Credentials[0], key, "", time.Now())
	if err != nil || secret.Type != corev1.SecretTypeSSHAuth || !reflect.DeepEqual(secret.StringData, map[string]string{"ssh-privatekey": key}) {
		t.Errorf("secret %+v %v", secret, err)
	}
}

func TestASigningKeyTakesOnlyFromAndNamespaces(t *testing.T) {
	if _, err := signingPolicy("{kind: signingKey, from: env:KEY}"); err != nil {
		t.Errorf("a bare signing key was refused: %v", err)
	}
	for _, bad := range []string{"hosts: [github.com]", "env: X", "prefix: x_", "ttl: 5m", "header: h", "paths: [/a]",
		"methods: [GET]", "keyFrom: file:k", "knownHostsFrom: file:k", "user: git", "ports: [22]",
		"namespaces: []", "namespaces: [\"a b\"]"} {
		if _, err := signingPolicy("{kind: signingKey, from: file:k, " + bad + "}"); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if _, err := signingPolicy("{from: env:A, hosts: [h.example], namespaces: [git]}"); err == nil {
		t.Error("a token took namespaces")
	}
	if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - {kind: signingKey, from: file:a}\n  - {kind: signingKey, from: file:b}\n")); err == nil {
		t.Error("two signing keys were accepted")
	}
}

func TestSigningPublicKeyIsTheKeysPublicHalf(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(private, "a comment")
	signer, _ := ssh.NewSignerFromKey(private)
	public, err := SigningPublicKey(string(pem.EncodeToMemory(block)))
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if err != nil || public != want {
		t.Fatalf("%q, %v; want %q", public, err, want)
	}
	locked, _ := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("secret"))
	if _, err := SigningPublicKey(string(pem.EncodeToMemory(locked))); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("a key with a passphrase: %v", err)
	}
	if _, err := SigningPublicKey("not a key"); err == nil {
		t.Error("not a key was accepted")
	}
}

func TestTheSandboxsGitSignsThroughTheAgent(t *testing.T) {
	env := SigningEnv("ssh-ed25519 AAAA")
	want := []string{"SSH_AUTH_SOCK=" + sandbox.AgentSocket, "GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=gpg.format", "GIT_CONFIG_VALUE_0=ssh",
		"GIT_CONFIG_KEY_1=user.signingkey", "GIT_CONFIG_VALUE_1=key::ssh-ed25519 AAAA",
		"GIT_CONFIG_KEY_2=commit.gpgsign", "GIT_CONFIG_VALUE_2=true"}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("env %q", env)
	}
	flags := launchFlags(Options{signingKey: "ssh-ed25519 AAAA"})
	if i := slices.Index(flags, "--agent"); i < 0 || flags[i+1] != sandbox.AgentSocket {
		t.Errorf("flags %q bind no agent", flags)
	}
	if slices.Contains(launchFlags(Options{}), "--agent") {
		t.Error("a run without a signing key got the agent")
	}
}
