// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/atgreen/gr8/internal/sandbox"
)

// A run gets a namespace of its own on gr8s (podster-1prn), where the agent may run
// Pods for its own purposes: a database for its tests, a service to try. gr8s makes it
// for a Pod labelled LabelCluster and deletes it when the run's Pod goes. The agent
// reaches the API server at RunAPIHost through the node's egress proxy, which injects
// the run's token: the sandbox's kubeconfig holds a stand-in.
const (
	LabelCluster = "gr8s.io/gr8-cluster"
	// RunAPIHost is the name the sandbox reaches the API server by.
	RunAPIHost = "kubernetes.gr8s.internal"
	// runTokenStandIn is the token the sandbox's kubeconfig carries; the proxy
	// writes the real one over it.
	runTokenStandIn = "gr8s-injected"
)

// RunNamespace is the namespace gr8s gives the run in the Pod named pod.
func RunNamespace(pod string) string {
	name := "run-" + pod
	if len(name) > 63 {
		name = name[:63]
	}
	for len(name) > 0 && name[len(name)-1] == '-' {
		name = name[:len(name)-1]
	}
	return name
}

// RunKubeconfig is the sandbox's kubeconfig for the run in the Pod named pod: the API
// at RunAPIHost, trusted through the egress CA as every host the proxy relays is, with
// a stand-in token, in the run's namespace.
func RunKubeconfig(pod string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: gr8-run
  cluster:
    server: https://%s
    certificate-authority: %s
users:
- name: agent
  user:
    token: %s
contexts:
- name: gr8-run
  context:
    cluster: gr8-run
    user: agent
    namespace: %s
current-context: gr8-run
`, RunAPIHost, sandbox.EgressCA, runTokenStandIn, RunNamespace(pod))
}

// writeRunKubeconfig writes the run's kubeconfig where the sandbox can be granted it,
// and returns its path.
func writeRunKubeconfig(home, pod string) (string, error) {
	directory := filepath.Join(home, ".local", "state", "gr8", "runs")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(directory, pod+".kubeconfig")
	return path, os.WriteFile(path, []byte(RunKubeconfig(pod)), 0o600)
}

// runNamespaceWait is how long gr8 waits for gr8s to give a run its namespace.
const runNamespaceWait = 10 * time.Second

// runNamespaceReady waits until gr8s has made the run in pod its namespace, seen by
// the SecurityProfile injecting its token (the namespace's last step), and says
// whether it did. A gr8s without podster-1prn never does: the agent is then told of
// no namespace and handed no kubeconfig that would reach nothing.
func runNamespaceReady(ctx context.Context, clientset kubernetes.Interface, namespace, pod string) bool {
	rest := clientset.Discovery().RESTClient()
	deadline := time.Now().Add(runNamespaceWait)
	for {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := rest.Get().AbsPath(fmt.Sprintf(securityProfiles, namespace), pod+"-cluster").Do(check).Error()
		cancel()
		if err == nil {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
}
