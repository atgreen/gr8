package client

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/atgreen/gr8/internal/sandbox"
)

// A signingKey credential (gr8s podster-0ii.4) is a key the sandbox's git signs its
// commits with through the node's agent, never holding it. gr8 stores the key for the
// node, and points the sandbox's git at the agent with the key's public half: git
// asks ssh-keygen -Y sign, which finds the private half in the agent.

// SigningPublicKey is the public half of privateKey, an unencrypted OpenSSH or PEM
// private key, in authorized_keys form without its comment.
func SigningPublicKey(privateKey string) (string, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privateKey))
	var passphrase *ssh.PassphraseMissingError
	if errors.As(err, &passphrase) {
		return "", errors.New("the signing key has a passphrase, which the node can't unlock: use a key without one")
	}
	if err != nil {
		return "", fmt.Errorf("the signing key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// SigningEnv is the environment pointing the sandbox's git at the node's agent to sign
// with publicKey. GIT_CONFIG_* outranks every config file, so the user's own signing
// settings (a GPG key the sandbox can't reach) give way inside the sandbox alone.
func SigningEnv(publicKey string) []string {
	settings := [][2]string{
		{"gpg.format", "ssh"},
		{"user.signingkey", "key::" + publicKey},
		{"commit.gpgsign", "true"},
	}
	env := []string{"SSH_AUTH_SOCK=" + sandbox.AgentSocket, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(settings))}
	for i, setting := range settings {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, setting[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, setting[1]))
	}
	return env
}
