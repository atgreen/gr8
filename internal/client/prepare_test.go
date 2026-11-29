// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func TestTheImagePodRunsOnlyTheImageAsTheUser(t *testing.T) {
	pod := prepareImagePod("gr8-alice", "gr8s-local", DefaultImage, Identity{User: "alice", UID: 1000, GID: 1000}, "abcde")
	spec := pod.Spec
	if spec.NodeName != "gr8s-local" || len(spec.Containers) != 1 || spec.Containers[0].Image != DefaultImage {
		t.Fatalf("pod %+v", spec)
	}
	if *spec.SecurityContext.RunAsUser != 1000 || *spec.SecurityContext.RunAsGroup != 1000 {
		t.Error("it doesn't run as the user")
	}
	context := spec.Containers[0].SecurityContext
	if *context.AllowPrivilegeEscalation || len(context.Capabilities.Drop) != 1 || context.Capabilities.Drop[0] != "ALL" {
		t.Error("it can gain privilege")
	}
	if len(spec.Volumes) != 0 || spec.HostNetwork || *spec.AutomountServiceAccountToken {
		t.Error("it holds more than the image")
	}
}

func TestImageFetchStateReadsTheNodesProgress(t *testing.T) {
	waiting := func(reason, message string) *corev1.Pod {
		return &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: message}}}}}}
	}
	if done, failed, status := imageFetchState(waiting("ContainerCreating", `Pulling image "registry.k8s.io/pause:3.10"`)); done || failed || status != "" {
		t.Errorf("pulling: %v %v %q", done, failed, status)
	}
	// A failed pull is retried by the node: keep waiting, saying so.
	if done, failed, status := imageFetchState(waiting("ErrImagePull", "503 Service Unavailable")); done || failed || status != "a pull failed; the node is retrying" {
		t.Errorf("failed pull: %v %v %q", done, failed, status)
	}
	if done, failed, status := imageFetchState(waiting("InvalidImageName", "bad")); done || !failed || status != "bad" {
		t.Errorf("invalid: %v %v %q", done, failed, status)
	}
	running := &corev1.Pod{Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	if done, failed, _ := imageFetchState(running); !done || failed {
		t.Error("a running Pod's image isn't fetched")
	}
}

func TestTheNodeSaysWhichImagesItHolds(t *testing.T) {
	node := &corev1.Node{Status: corev1.NodeStatus{Images: []corev1.ContainerImage{{Names: []string{"registry.k8s.io/pause:3.10", "registry.k8s.io/pause@sha256:00"}}}}}
	if !nodeHasImage(node, DefaultImage) || nodeHasImage(node, "docker.io/library/busybox:latest") {
		t.Error("nodeHasImage")
	}
}

func TestAProgressLineWithoutATerminalIsPrintedOnce(t *testing.T) {
	var out bytes.Buffer
	progress := newSpinner(&out, false, "fetching the sandbox image x")
	progress.update("Pulling image", 3*time.Second)
	progress.finish("the sandbox image is here (3s)")
	if got := out.String(); got != "gr8: fetching the sandbox image x\ngr8: the sandbox image is here (3s)\n" {
		t.Errorf("out %q", got)
	}
	out.Reset()
	progress = newSpinner(&out, true, "fetching x")
	progress.update("Pulling image", 2*time.Second)
	progress.finish("done")
	if got := out.String(); !strings.Contains(got, "\r\x1b[Kgr8: ⠋ fetching x 2s (Pulling image)") || !strings.HasSuffix(got, "\r\x1b[Kgr8: done\n") {
		t.Errorf("terminal out %q", got)
	}
	// A status longer than the terminal is cut to one row, so a redraw replaces it whole.
	out.Reset()
	progress = newSpinner(&out, true, "fetching x")
	progress.width = func() int { return 20 }
	progress.update(strings.Repeat("long ", 20), time.Second)
	if line := strings.TrimPrefix(out.String(), "\r\x1b[K"); len([]rune(line)) != 19 {
		t.Errorf("line of %d runes for 20 columns: %q", len([]rune(line)), line)
	}
}
