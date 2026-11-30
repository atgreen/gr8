package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestAllowPolicySelectsOnlyThisRunsPod(t *testing.T) {
	pod := NewPod(PodRequest{Namespace: "gr8", Command: "curl", Identity: Identity{User: "green"}}, "abcde")
	if pod.Labels[LabelRun] != pod.Name {
		t.Fatalf("run label %q, want the Pod's name %q", pod.Labels[LabelRun], pod.Name)
	}
	raw, _ := json.Marshal(AllowPolicy("gr8", pod.Name, []string{"example.com", "*.github.com"}))
	var policy struct {
		Metadata struct{ Name string }
		Spec     struct {
			Tier    string
			Subject struct {
				Pods struct {
					NamespaceSelector struct{ MatchLabels map[string]string }
					PodSelector       struct{ MatchLabels map[string]string }
				}
			}
			Egress []struct {
				Action string
				To     []struct{ DomainNames []string }
			}
		}
	}
	if err := json.Unmarshal(raw, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Metadata.Name != AllowPolicyName("gr8", pod.Name) || policy.Spec.Tier != "Admin" {
		t.Errorf("policy %s in tier %s", policy.Metadata.Name, policy.Spec.Tier)
	}
	subject := policy.Spec.Subject.Pods
	if !reflect.DeepEqual(subject.PodSelector.MatchLabels, map[string]string{LabelRun: pod.Name}) ||
		subject.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "gr8" {
		t.Errorf("subject %+v, want this Pod alone", subject)
	}
	// Accept only: the sandbox's own baseline denies the rest.
	if len(policy.Spec.Egress) != 1 || policy.Spec.Egress[0].Action != "Accept" ||
		!reflect.DeepEqual(policy.Spec.Egress[0].To[0].DomainNames, []string{"example.com", "*.github.com"}) {
		t.Errorf("egress %+v", policy.Spec.Egress)
	}
}

func TestTheCommandWaitsForTheNodeToEnforceItsNetworkPolicy(t *testing.T) {
	pod := NewPod(PodRequest{Namespace: "gr8", Command: "curl"}, "abcde")
	if len(pod.Spec.ReadinessGates) != 1 || pod.Spec.ReadinessGates[0].ConditionType != NetworkReady {
		t.Fatalf("readiness gates %v", pod.Spec.ReadinessGates)
	}
	ready := corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionTrue}
	notReady := corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionFalse}
	pending := corev1.PodCondition{Type: NetworkReady, Status: corev1.ConditionFalse}
	for _, test := range []struct {
		conditions      []corev1.PodCondition
		ready, reported bool
	}{
		// Ready waits for the gate, even where the server does not list it.
		{[]corev1.PodCondition{ready}, true, true},
		{[]corev1.PodCondition{notReady, pending}, false, true},
		// A node that predates the gate reports neither.
		{[]corev1.PodCondition{notReady}, false, false},
	} {
		pod.Status.Conditions = test.conditions
		if ready, reported := networkReady(pod); ready != test.ready || reported != test.reported {
			t.Errorf("%v: ready %v reported %v", test.conditions, ready, reported)
		}
	}
}

// A ClusterNetworkPolicy is cluster-scoped, but a Pod's name is unique only in its
// namespace: two users' runs may share a name, and each needs a policy of its own
// (podster-g4nm.39).
func TestAllowPolicyNamesDifferAcrossNamespaces(t *testing.T) {
	alice, bob := AllowPolicyName("gr8-alice", "gr8-claude-abcde"), AllowPolicyName("gr8-bob", "gr8-claude-abcde")
	if alice == bob {
		t.Fatalf("both runs' policies are named %q", alice)
	}
	if alice != AllowPolicyName("gr8-alice", "gr8-claude-abcde") {
		t.Error("a run's policy name is not stable")
	}
	// Splitting namespace and Pod differently is a different run.
	if AllowPolicyName("gr8-a", "b-c") == AllowPolicyName("gr8-a-b", "c") {
		t.Error("namespace and Pod run together")
	}
	if !strings.HasPrefix(alice, "gr8-claude-abcde-") {
		t.Errorf("policy %q doesn't say whose run it is for", alice)
	}
	for _, pod := range []string{"gr8-claude-abcde", PodName(strings.Repeat("x", 80), "abcde"), strings.Repeat("y", 253)} {
		name := AllowPolicyName("gr8-"+strings.Repeat("u", 58), pod)
		if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
			t.Errorf("AllowPolicyName for %q = %q: %v", pod, name, errs)
		}
	}
	policy := AllowPolicy("gr8-alice", "gr8-claude-abcde", []string{"example.com"})
	if got := policy["metadata"].(map[string]any)["name"]; got != alice {
		t.Errorf("AllowPolicy is named %v, want %q", got, alice)
	}
}

// requests answers what the handler says and records each request's method and path.
func requests(t *testing.T, handler func(method, path string) (int, string)) (kubernetes.Interface, *[]string) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		status, body := handler(r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	clientset, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	return clientset, &seen
}

const notFound = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`

func TestTheRunsPolicyIsMadeAskedAboutAndDeletedByOneName(t *testing.T) {
	path := clusterNetworkPolicies + "/" + AllowPolicyName("gr8-alice", "gr8-claude-abcde")
	clientset, seen := requests(t, func(method, _ string) (int, string) {
		if method == http.MethodGet {
			return http.StatusNotFound, notFound
		}
		return http.StatusOK, `{}`
	})
	if err := createAllowPolicy(context.Background(), clientset, "gr8-alice", "gr8-claude-abcde", []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := decideRunHost(context.Background(), clientset, "gr8-alice", "gr8-claude-abcde", "pypi.org", true); err != nil {
		t.Fatal(err)
	}
	deleteAllowPolicy(clientset, "gr8-alice", "gr8-claude-abcde")
	want := []string{"POST " + clusterNetworkPolicies, "GET " + path, "POST " + clusterNetworkPolicies, "DELETE " + path}
	if !reflect.DeepEqual(*seen, want) {
		t.Errorf("requests %v, want %v", *seen, want)
	}
}

// A run an older gr8 left has its policy named as the Pod; cleaning the run up deletes
// it only when it is this run's, as its subject says.
func TestCleaningUpARunDeletesItsOldNamedPolicyOnlyWhenItIsThisRuns(t *testing.T) {
	legacy := clusterNetworkPolicies + "/gr8-claude-abcde"
	for _, test := range []struct {
		namespace string
		deleted   bool
	}{{"gr8-alice", true}, {"gr8-bob", false}} {
		owner, _ := json.Marshal(AllowPolicy(test.namespace, "gr8-claude-abcde", []string{"example.com"}))
		var object map[string]any
		_ = json.Unmarshal(owner, &object)
		object["metadata"] = map[string]any{"name": "gr8-claude-abcde", "uid": "u1"}
		owner, _ = json.Marshal(object)
		clientset, seen := requests(t, func(method, path string) (int, string) {
			if method == http.MethodGet && path == legacy {
				return http.StatusOK, string(owner)
			}
			return http.StatusOK, `{}`
		})
		deleteLegacyAllowPolicy(clientset, "gr8-alice", "gr8-claude-abcde")
		if got := slices.Contains(*seen, "DELETE "+legacy); got != test.deleted {
			t.Errorf("the old-named policy for %s's run: deleted %v, requests %v", test.namespace, got, *seen)
		}
	}
}
