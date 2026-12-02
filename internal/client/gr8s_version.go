package client

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// RequiredGr8s is the gr8s release gr8 needs on the server and on the node its
// sandbox runs on: the one its packages depend on and carry (releng/gr8s-release).
// An older one fails in ways that don't say why, such as a 403 or 404, or a node
// that doesn't know gr8's credential stand-ins and overwrites instead of swapping
// them (podster-v11u).
const RequiredGr8s = "v1.37.2-gr8s.23"

// gr8sRelease is a gr8s release's Kubernetes version and its gr8s suffix.
type gr8sRelease [4]int

// parseGr8sRelease reads a version such as v1.37.2-gr8s.15 (as /version and a
// Node's kubeletVersion report it). A build that isn't a release, such as
// v1.37.2-g501d067+dirty, isn't known.
func parseGr8sRelease(version string) (gr8sRelease, bool) {
	version, _, _ = strings.Cut(strings.TrimPrefix(version, "v"), "+")
	kubernetes, suffix, ok := strings.Cut(version, "-gr8s.")
	if !ok {
		return gr8sRelease{}, false
	}
	fields := append(strings.Split(kubernetes, "."), suffix)
	if len(fields) != 4 {
		return gr8sRelease{}, false
	}
	var release gr8sRelease
	for i, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 {
			return gr8sRelease{}, false
		}
		release[i] = n
	}
	return release, true
}

func (release gr8sRelease) olderThan(other gr8sRelease) bool {
	for i := range release {
		if release[i] != other[i] {
			return release[i] < other[i]
		}
	}
	return false
}

// gr8sTooOld says why gr8 can't run when the server's version or that of NODE,
// this machine's node, is a gr8s release older than RequiredGr8s.
func gr8sTooOld(server, node, nodeVersion string) error {
	required, _ := parseGr8sRelease(RequiredGr8s)
	tooOld := func(version string) bool {
		release, known := parseGr8sRelease(version)
		return known && release.olderThan(required)
	}
	switch {
	case tooOld(server):
		return fmt.Errorf("the gr8s server runs %s, but gr8 needs gr8s %s or later: upgrade gr8s", server, RequiredGr8s)
	case tooOld(nodeVersion):
		return fmt.Errorf("this machine's node, %s, runs %s, but gr8 needs gr8s %s or later: upgrade gr8s here", node, nodeVersion, RequiredGr8s)
	}
	return nil
}

// checkGr8s refuses to run against a gr8s server or NODE older than RequiredGr8s.
// A version it can't read is no reason to refuse.
func checkGr8s(ctx context.Context, clientset kubernetes.Interface, node string) error {
	var server, nodeVersion string
	if info, err := clientset.Discovery().ServerVersion(); err == nil {
		server = info.GitVersion
	}
	if object, err := clientset.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{}); err == nil {
		nodeVersion = object.Status.NodeInfo.KubeletVersion
	}
	return gr8sTooOld(server, node, nodeVersion)
}
