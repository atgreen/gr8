// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"golang.org/x/term"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// DefaultImage is the image a gr8 Pod names. Its files are never used, but the node
// fetches it for the first Pod it runs, which made a new machine's first run wait
// most of a quarter-minute.
const DefaultImage = "registry.k8s.io/pause:3.10"

// PrepareSandboxImage has this machine's node fetch image, unless it holds it
// already, by starting a Pod of it in namespace and deleting it once it runs, so a
// first gr8 run doesn't wait for it. It reports on out as it waits, with a spinner on
// a terminal. A fetch that fails is reported, not returned: the node is up, and the
// first run fetches the image itself.
func PrepareSandboxImage(ctx context.Context, clientset kubernetes.Interface, namespace, image string, out *os.File) {
	node, err := localNode(ctx, clientset)
	if err != nil {
		return
	}
	if object, err := clientset.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{}); err == nil && nodeHasImage(object, image) {
		return
	}
	identity, err := currentIdentity()
	if err != nil {
		return
	}
	pod, err := clientset.CoreV1().Pods(namespace).Create(ctx, prepareImagePod(namespace, node, image, identity, randomSuffix()), metav1.CreateOptions{})
	if err != nil {
		fmt.Fprintf(out, "gr8: couldn't fetch the sandbox image now (%v); the first run will\n", err)
		return
	}
	defer func() {
		_ = clientset.CoreV1().Pods(namespace).Delete(context.Background(), pod.Name,
			metav1.DeleteOptions{GracePeriodSeconds: ptr(int64(0))})
	}()
	// Two minutes for a fetch, retries included: past that, the first run waits instead.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	progress := newSpinner(out, term.IsTerminal(int(out.Fd())), "fetching the sandbox image "+image)
	defer progress.stop()
	for start := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		current, err := clientset.CoreV1().Pods(namespace).Get(ctx, pod.Name, metav1.GetOptions{})
		if err != nil {
			progress.finish(fmt.Sprintf("couldn't watch it (%v); the first run will fetch it", err))
			return
		}
		done, failed, status := imageFetchState(current)
		switch {
		case done:
			progress.finish(fmt.Sprintf("the sandbox image is here (%s)", time.Since(start).Round(time.Second)))
			return
		case failed:
			progress.finish(fmt.Sprintf("couldn't fetch it: %s; the first run will try again", status))
			return
		}
		progress.update(status, time.Since(start))
		if ctx.Err() != nil {
			progress.finish("timed out; the first run will fetch it")
			return
		}
	}
}

// nodeHasImage says whether node reports holding image.
func nodeHasImage(node *corev1.Node, image string) bool {
	for _, held := range node.Status.Images {
		if slices.Contains(held.Names, image) {
			return true
		}
	}
	return false
}

// prepareImagePod is a Pod that only runs image on node: as identity, with nothing
// that gr8's own Pods have beyond it, which is all gr8s's tenancy admits.
func prepareImagePod(namespace, node, image string, identity Identity, suffix string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gr8-prepare-" + suffix,
			Namespace: namespace,
			Labels:    map[string]string{LabelManagedBy: "gr8"},
		},
		Spec: corev1.PodSpec{
			NodeName:                      node,
			RestartPolicy:                 corev1.RestartPolicyNever,
			AutomountServiceAccountToken:  ptr(false),
			EnableServiceLinks:            ptr(false),
			TerminationGracePeriodSeconds: ptr(int64(0)),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsUser:  ptr(identity.UID),
				RunAsGroup: ptr(identity.GID),
			},
			Containers: []corev1.Container{{
				Name:  "image",
				Image: image,
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr(false),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
}

// imageFetchState reads pod: whether its image is fetched (it runs, or ran), whether
// fetching failed, and what the node says it is doing.
func imageFetchState(pod *corev1.Pod) (done, failed bool, status string) {
	if pod.Status.Phase == corev1.PodRunning || pod.Status.Phase == corev1.PodSucceeded {
		return true, false, ""
	}
	for _, container := range pod.Status.ContainerStatuses {
		if container.State.Running != nil || container.State.Terminated != nil {
			return true, false, ""
		}
		if waiting := container.State.Waiting; waiting != nil {
			switch waiting.Reason {
			case "InvalidImageName":
				return false, true, firstNonEmpty(waiting.Message, waiting.Reason)
			case "ErrImagePull", "ImagePullBackOff":
				// The node retries a pull that failed, as one does when its image
				// mirror isn't serving yet just after gr8s starts.
				return false, false, "a pull failed; the node is retrying"
			}
			return false, false, ""
		}
	}
	if pod.Status.Phase == corev1.PodFailed {
		return false, true, firstNonEmpty(pod.Status.Message, pod.Status.Reason, "the Pod failed")
	}
	return false, false, ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// spinner shows what gr8 is waiting for: on a terminal one line, redrawn with a
// spinner, the node's status and the time so far; elsewhere the line once and the
// outcome.
type spinner struct {
	out      io.Writer
	terminal bool
	width    func() int // the terminal's columns, 0 when unknown
	what     string
	frame    int
	drawn    bool
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func newSpinner(out io.Writer, terminal bool, what string) *spinner {
	progress := &spinner{out: out, terminal: terminal, what: what, width: func() int { return 0 }}
	if file, ok := out.(*os.File); ok && terminal {
		progress.width = func() int {
			columns, _, _ := term.GetSize(int(file.Fd()))
			return columns
		}
	}
	if !terminal {
		fmt.Fprintf(out, "gr8: %s\n", what)
	}
	return progress
}

func (progress *spinner) update(status string, elapsed time.Duration) {
	if !progress.terminal {
		return
	}
	line := fmt.Sprintf("gr8: %s %s %ds", spinnerFrames[progress.frame%len(spinnerFrames)], progress.what,
		int(elapsed.Seconds()))
	if status != "" {
		line += " (" + status + ")"
	}
	progress.frame++
	// One row, always: a line that wrapped would leave its rest behind at each redraw.
	if columns := progress.width(); columns > 1 {
		if runes := []rune(line); len(runes) > columns-1 {
			line = string(runes[:columns-1])
		}
	}
	fmt.Fprintf(progress.out, "\r\x1b[K%s", line)
	progress.drawn = true
}

// finish replaces the spinner with outcome, on its own line.
func (progress *spinner) finish(outcome string) {
	if progress.drawn {
		fmt.Fprint(progress.out, "\r\x1b[K")
		progress.drawn = false
	}
	fmt.Fprintf(progress.out, "gr8: %s\n", outcome)
	progress.what = ""
}

// stop clears a spinner left drawn, as when its caller returns early.
func (progress *spinner) stop() {
	if progress.drawn {
		fmt.Fprint(progress.out, "\r\x1b[K")
		progress.drawn = false
	}
}
