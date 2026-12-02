// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

// DashboardArgs is gr8s's command line for gr8 --dashboard: gr8s dashboard with the
// kubeconfig gr8 uses (named, $GR8_KUBECONFIG, or the one setup wrote) and extra after
// it. gr8s dashboard reads only --kubeconfig, $KUBECONFIG or ~/.kube/config, so a gr8
// user otherwise had to name ~/.config/gr8/kubeconfig themselves (podster-1hjf).
func DashboardArgs(named string, getenv func(string) string, home string, extra []string) []string {
	args := []string{"dashboard"}
	if path := DefaultKubeconfig(named, getenv, home); path != "" {
		args = append(args, "--kubeconfig", path)
	}
	return append(args, extra...)
}
