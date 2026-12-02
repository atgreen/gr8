// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// gr8s dashboard reads --kubeconfig, $KUBECONFIG or ~/.kube/config, never gr8's own;
// gr8 --dashboard hands it the kubeconfig gr8 itself uses (podster-1hjf).
func TestDashboardRunsGr8sWithGr8sOwnKubeconfig(t *testing.T) {
	home := t.TempDir()
	written := SetupKubeconfig(home)
	if err := os.MkdirAll(filepath.Dir(written), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(written, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if got := DashboardArgs("", none, home, []string{"--port", "9090"}); !slices.Equal(got,
		[]string{"dashboard", "--kubeconfig", written, "--port", "9090"}) {
		t.Errorf("setup's kubeconfig: %q", got)
	}
	if got := DashboardArgs("/k/named", none, home, nil); !slices.Equal(got, []string{"dashboard", "--kubeconfig", "/k/named"}) {
		t.Errorf("a named kubeconfig: %q", got)
	}
	env := func(name string) string {
		if name == GR8KubeconfigEnv {
			return "/k/env"
		}
		return ""
	}
	if got := DashboardArgs("", env, home, nil); !slices.Equal(got, []string{"dashboard", "--kubeconfig", "/k/env"}) {
		t.Errorf("$GR8_KUBECONFIG: %q", got)
	}
	// Without one of gr8's own, gr8s dashboard chooses as it always does.
	if got := DashboardArgs("", none, t.TempDir(), nil); !slices.Equal(got, []string{"dashboard"}) {
		t.Errorf("no gr8 kubeconfig: %q", got)
	}
}
