package client

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestExplainShowsTheClusterDetailOnlyUnderVerbose(t *testing.T) {
	detail := errors.New(`Pod gr8/gr8-sh-x: ContainerCreating: network not ready`)
	err := fmt.Errorf("attaching: %w", plain(detail, "the sandbox didn't start within 2 minutes"+verboseHint))
	if got, want := Explain(err, false), "attaching: the sandbox didn't start within 2 minutes (gr8 -v says why)"; got != want {
		t.Errorf("Explain = %q, want %q", got, want)
	}
	want := "attaching: the sandbox didn't start within 2 minutes\ngr8: in detail: " + detail.Error()
	if got := Explain(err, true); got != want {
		t.Errorf("Explain under -v = %q, want %q", got, want)
	}
	if got := Explain(errors.New("plain already"), true); got != "plain already" {
		t.Errorf("an error with no detail is said as it is, got %q", got)
	}
}

func TestClusterTroubleSpeaksOfTheSandbox(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	pods := schema.GroupResource{Resource: "pods"}
	for _, test := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("Get \"https://127.0.0.1:6443/api/v1/nodes\": %w", refused), unreachable},
		{apierrors.NewUnauthorized("token expired"),
			"gr8s doesn't accept gr8's credential, so it couldn't start the sandbox (gr8 --setup gets a new one)"},
		{apierrors.NewForbidden(pods, "gr8-sh-x", errors.New("exceeded quota: compute")),
			`gr8s refused to start the sandbox: pods "gr8-sh-x" is forbidden: exceeded quota: compute`},
		{apierrors.NewInternalError(errors.New("etcd")), "couldn't start the sandbox (gr8 -v says why)"},
	} {
		err := clusterTrouble("start the sandbox", test.err)
		if err.Error() != test.want {
			t.Errorf("clusterTrouble(%v) = %q, want %q", test.err, err, test.want)
		}
		if !errors.Is(err, test.err) {
			t.Errorf("clusterTrouble(%v) should keep it as its detail", test.err)
		}
		for _, word := range []string{"Pod ", "node", "kubeconfig", "namespace"} {
			if strings.Contains(err.Error(), word) {
				t.Errorf("clusterTrouble says %q: %q", word, err)
			}
		}
	}
}

func TestLocalNodeSaysWhatToDoWhenThisMachineRunsNoSandboxes(t *testing.T) {
	nodes := []corev1.Node{node("gr8s2", "10.77.77.20")}
	_, err := LocalNode(nodes, []net.IP{net.ParseIP("192.0.2.1")})
	if err == nil || !strings.Contains(err.Error(), "gr8 --setup") ||
		strings.Contains(strings.ReplaceAll(err.Error(), "--node", ""), "node") {
		t.Errorf("LocalNode = %v", err)
	}
	if detail := Explain(err, true); !strings.Contains(detail, "gr8s2") {
		t.Errorf("under -v the nodes are named: %q", detail)
	}
}

func TestClientsSaysHowToGetACredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	_, _, err := clients(path)
	if err == nil || !strings.Contains(err.Error(), "gr8 --setup") || strings.Contains(err.Error(), "kubeconfig") {
		t.Errorf("clients = %v", err)
	}
	if !strings.Contains(Explain(err, true), "gr8: in detail: ") {
		t.Errorf("under -v the loader's error follows: %q", Explain(err, true))
	}
}
