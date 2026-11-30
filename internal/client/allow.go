package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// A gr8 sandbox may reach only the names a ClusterNetworkPolicy allows
// (podster-1mzb). For --allow, gr8 creates one that selects this run's Pod alone
// and deletes it with the Pod; RBAC on clusternetworkpolicies decides who may.
const clusterNetworkPolicies = "/apis/policy.networking.k8s.io/v1alpha2/clusternetworkpolicies"

// AllowPolicyName is the name of the ClusterNetworkPolicy for the run in the Pod named
// pod in namespace. The policy is cluster-scoped and a Pod's name is unique only in its
// namespace, so the name carries a digest of both: two users' runs of the same name
// each get their own (podster-g4nm.39). The Pod's name leads, for whoever lists them.
func AllowPolicyName(namespace, pod string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + pod))
	digest := hex.EncodeToString(sum[:])[:12]
	// A DNS subdomain is at most 253 characters; gr8's Pod names are far shorter.
	if limit := 253 - len(digest) - 1; len(pod) > limit {
		pod = strings.TrimRight(pod[:limit], "-.")
	}
	return pod + "-" + digest
}

// AllowPolicy is the ClusterNetworkPolicy letting the Pod named pod reach names.
func AllowPolicy(namespace, pod string, names []string) map[string]any {
	domains := make([]any, len(names))
	for i, name := range names {
		domains[i] = name
	}
	return map[string]any{
		"apiVersion": "policy.networking.k8s.io/v1alpha2", "kind": "ClusterNetworkPolicy",
		"metadata": map[string]any{"name": AllowPolicyName(namespace, pod), "labels": map[string]any{LabelManagedBy: "gr8"}},
		"spec": map[string]any{
			"tier": "Admin", "priority": 10,
			"subject": map[string]any{"pods": map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": namespace}},
				"podSelector":       map[string]any{"matchLabels": map[string]any{LabelRun: pod}},
			}},
			"egress": []any{map[string]any{
				"name": "gr8-allow", "action": "Accept",
				"to": []any{map[string]any{"domainNames": domains}},
			}},
		},
	}
}

func createAllowPolicy(ctx context.Context, clientset kubernetes.Interface, namespace, pod string, names []string) error {
	body, err := json.Marshal(AllowPolicy(namespace, pod, names))
	if err != nil {
		return err
	}
	err = clientset.Discovery().RESTClient().Post().AbsPath(clusterNetworkPolicies).
		Body(body).SetHeader("Content-Type", "application/json").Do(ctx).Error()
	if err != nil {
		return clusterTrouble("allow the sandbox to reach "+strings.Join(names, ", "), err)
	}
	return nil
}

func deleteAllowPolicy(clientset kubernetes.Interface, namespace, pod string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = clientset.Discovery().RESTClient().Delete().
		AbsPath(clusterNetworkPolicies, AllowPolicyName(namespace, pod)).Do(ctx).Error()
}

// deleteLegacyAllowPolicy deletes the policy a gr8 before podster-g4nm.39 made for the
// run, named as its Pod alone, when its subject says it is this run's: under that name
// another user's run may have one.
func deleteLegacyAllowPolicy(clientset kubernetes.Interface, namespace, pod string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rest := clientset.Discovery().RESTClient()
	raw, err := rest.Get().AbsPath(clusterNetworkPolicies, pod).DoRaw(ctx)
	if err != nil {
		return
	}
	var policy struct {
		Metadata struct{ UID string }
		Spec     struct {
			Subject struct {
				Pods struct {
					NamespaceSelector struct{ MatchLabels map[string]string }
					PodSelector       struct{ MatchLabels map[string]string }
				}
			}
		}
	}
	if json.Unmarshal(raw, &policy) != nil || policy.Metadata.UID == "" {
		return
	}
	subject := policy.Spec.Subject.Pods
	if subject.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != namespace ||
		subject.PodSelector.MatchLabels[LabelRun] != pod {
		return
	}
	// The UID precondition: it is the policy just read that goes, not a newer one.
	uid := types.UID(policy.Metadata.UID)
	body, _ := json.Marshal(metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	_ = rest.Delete().AbsPath(clusterNetworkPolicies, pod).Body(body).
		SetHeader("Content-Type", "application/json").Do(ctx).Error()
}
