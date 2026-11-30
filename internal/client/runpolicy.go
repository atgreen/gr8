package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// What a policy adds to one run (podster-wv1w.14): its credentials' Secrets and the
// SecurityProfile injecting them, owned by the run's Pod so they go with it even if
// gr8 doesn't; and, for its egress block, a SandboxProfile for this run alone,
// which is cluster-scoped and so is deleted when the run ends.

const (
	securityProfiles = "/apis/agents.kruise.io/v1alpha1/namespaces/%s/securityprofiles"
	sandboxProfiles  = "/apis/gr8.gr8s.io/v1alpha1/sandboxprofiles"
)

func ownedBy(pod *corev1.Pod) []metav1.OwnerReference {
	return []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}}
}

// CredentialSecretName names a run's i-th credential's Secret.
func CredentialSecretName(pod string, i int) string { return fmt.Sprintf("%s-credential-%d", pod, i) }

// RunSecurityProfile is the SecurityProfile injecting credentials into the requests
// of the Pod named pod alone, each from its CredentialSecretName.
func RunSecurityProfile(namespace, pod string, credentials []PolicyCredential, extra ...any) map[string]any {
	var rules []any
	for i, credential := range credentials {
		hosts := make([]any, len(credential.Hosts))
		for j, host := range credential.Hosts {
			hosts[j] = host
		}
		match := map[string]any{"domains": hosts, "schemes": []any{"https"}}
		if credential.Kind == CredentialSigningKey {
			// For no host: the node's agent signs with it for this Pod alone.
			signingKey := map[string]any{}
			if len(credential.Namespaces) > 0 {
				namespaces := make([]any, len(credential.Namespaces))
				for j, namespace := range credential.Namespaces {
					namespaces[j] = namespace
				}
				signingKey["namespaces"] = namespaces
			}
			rules = append(rules, map[string]any{
				"name": fmt.Sprintf("credential-%d", i),
				"actions": map[string]any{"tokenTransformation": map[string]any{
					"type": "SigningKey", "failStrategy": "Block",
					"credentialRef": map[string]any{"secret": map[string]any{"name": CredentialSecretName(pod, i)}},
					"signingKey":    signingKey,
				}},
			})
			continue
		}
		if !credential.carriesStandIn() {
			transformation := map[string]any{
				"type": "ClientCertificate", "failStrategy": "Block",
				"credentialRef": map[string]any{"secret": map[string]any{"name": CredentialSecretName(pod, i)}},
			}
			if credential.Kind == CredentialSSHKey {
				// The bastion logs in to the host's SSH, so no scheme narrows it.
				delete(match, "schemes")
				transformation["type"] = "SSHKey"
				sshKey := map[string]any{}
				if credential.User != "" {
					sshKey["user"] = credential.User
				}
				if len(credential.Ports) > 0 {
					ports := make([]any, len(credential.Ports))
					for j, port := range credential.Ports {
						ports[j] = port
					}
					sshKey["ports"] = ports
				}
				transformation["sshKey"] = sshKey
			}
			rules = append(rules, map[string]any{
				"name": fmt.Sprintf("credential-%d", i), "match": []any{match},
				"actions": map[string]any{"tokenTransformation": transformation},
			})
			continue
		}
		if len(credential.Paths) > 0 {
			var paths []any
			for _, path := range credential.Paths {
				if exact, ok := strings.CutPrefix(path, "="); ok {
					paths = append(paths, map[string]any{"type": "Exact", "value": exact})
				} else {
					paths = append(paths, map[string]any{"type": "Prefix", "value": path})
				}
			}
			match["paths"] = paths
		}
		if len(credential.Methods) > 0 {
			methods := make([]any, len(credential.Methods))
			for j, method := range credential.Methods {
				methods[j] = method
			}
			match["methods"] = methods
		}
		rules = append(rules, map[string]any{
			"name":  fmt.Sprintf("credential-%d", i),
			"match": []any{match},
			"actions": map[string]any{"tokenTransformation": map[string]any{
				"type": "ApiKey", "failStrategy": "Block",
				"credentialRef": map[string]any{"secret": map[string]any{"name": CredentialSecretName(pod, i), "key": "token"}},
				"apiKey": map[string]any{
					"targetHeaders": map[string]any{"names": []any{credential.Header}},
					"value":         map[string]any{"template": credential.Template},
				},
			}},
		})
	}
	rules = append(rules, extra...)
	return map[string]any{
		"apiVersion": "agents.kruise.io/v1alpha1", "kind": "SecurityProfile",
		"metadata": map[string]any{"name": pod, "namespace": namespace, "labels": map[string]any{LabelManagedBy: "gr8"}},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]any{LabelRun: pod}},
			"rules":    rules,
		},
	}
}

// RunProfileName is the name of the SandboxProfile for the run in the Pod named pod
// in namespace: the Pod's name and a digest of its namespace, since the profile is
// cluster-scoped and a Pod's name is unique only in its namespace (podster-g4nm.42).
// The Pod's LabelRunProfile carries it, so it stays a label value.
func RunProfileName(namespace, pod string) string {
	name := AllowPolicyName(namespace, pod)
	if len(name) > 63 {
		digest := name[len(name)-12:]
		name = strings.TrimRight(pod[:63-len(digest)-1], "-.") + "-" + digest
	}
	return name
}

// RunSandboxProfile is the SandboxProfile carrying a policy's egress block for the
// run of command in the Pod named pod in namespace alone; the node prefers it to any
// other. It names its namespace, as the server requires of a gr8 user's (podster-tcr8).
func RunSandboxProfile(namespace, pod, command string, egress map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "gr8.gr8s.io/v1alpha1", "kind": "SandboxProfile",
		"metadata": map[string]any{"name": RunProfileName(namespace, pod), "labels": map[string]any{LabelManagedBy: "gr8", LabelRun: pod}},
		"spec": map[string]any{"commands": []any{command}, "run": pod, "egress": egress,
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": namespace}}},
	}
}

// AnnotationStandIn records on a credential's Secret the stand-in its sandbox holds.
const AnnotationStandIn = "gr8s.io/stand-in"

// AnnotationStandInExpires records on a credential's Secret when its stand-in ends, in
// RFC 3339 UTC, for a credential with a ttl (podster-wv1w.30).
const AnnotationStandInExpires = "gr8s.io/stand-in-expires"

// StandInExpiry is when a stand-in minted at now with ttl ends, as the proxy reads it;
// "" for no ttl.
func StandInExpiry(ttl string, now time.Time) string {
	duration, err := time.ParseDuration(ttl)
	if ttl == "" || err != nil {
		return ""
	}
	return now.Add(duration).UTC().Format("2006-01-02T15:04:05Z")
}

// credentialSecret is the Secret holding a run's i-th credential, value, annotated
// with its stand-in and any expiry; a client certificate's is a kubernetes.io/tls
// Secret (podster-wv1w.32).
func credentialSecret(pod *corev1.Pod, i int, credential PolicyCredential, value, standIn string,
	now time.Time) (*corev1.Secret, error) {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: CredentialSecretName(pod.Name, i), Namespace: pod.Namespace,
			Labels: map[string]string{LabelManagedBy: "gr8", LabelRun: pod.Name}},
		Type:       corev1.SecretTypeOpaque,
		StringData: map[string]string{"token": value},
	}
	if credential.Kind == CredentialClientCertificate {
		certificates, key, err := ClientCertificatePEM(value)
		if err != nil {
			return nil, fmt.Errorf("credential %d: %w", i, err)
		}
		secret.Type = corev1.SecretTypeTLS
		secret.StringData = map[string]string{corev1.TLSCertKey: certificates, corev1.TLSPrivateKeyKey: key}
	}
	if credential.Kind == CredentialSSHKey {
		key, knownHosts, err := SSHKeyBundle(value)
		if err != nil {
			return nil, fmt.Errorf("credential %d: %w", i, err)
		}
		secret.Type = corev1.SecretTypeSSHAuth
		secret.StringData = map[string]string{corev1.SSHAuthPrivateKey: key, "known_hosts": knownHosts}
	}
	if credential.Kind == CredentialSigningKey {
		secret.Type = corev1.SecretTypeSSHAuth
		secret.StringData = map[string]string{corev1.SSHAuthPrivateKey: value}
	}
	if standIn != "" {
		// The proxy swaps this credential in where a request carries its stand-in
		// (podster-wv1w.27).
		secret.Annotations = map[string]string{AnnotationStandIn: standIn}
		if expires := StandInExpiry(credential.TTL, now); expires != "" {
			secret.Annotations[AnnotationStandInExpires] = expires
		}
	}
	return secret, nil
}

// createPolicyCredentials creates a Secret holding each of values, annotated with
// its stand-in, and the SecurityProfile injecting them for the Pod pod will be. They
// come before the Pod: a node receives a Secret with the assignment of the Pod that
// uses it, so one made after would not reach it.
func createPolicyCredentials(ctx context.Context, clientset kubernetes.Interface, pod *corev1.Pod,
	credentials []PolicyCredential, values, standIns []string, loginRules []any) error {
	if len(credentials) == 0 && len(loginRules) == 0 {
		return nil
	}
	for i, value := range values {
		standIn := ""
		if i < len(standIns) {
			standIn = standIns[i]
		}
		secret, err := credentialSecret(pod, i, credentials[i], value, standIn, time.Now())
		if err != nil {
			return err
		}
		if _, err := clientset.CoreV1().Secrets(pod.Namespace).Create(ctx, secret, metav1.CreateOptions{}); err != nil {
			return clusterTrouble(fmt.Sprintf("store the policy's credential %d", i), err)
		}
	}
	return postObject(ctx, clientset, fmt.Sprintf(securityProfiles, pod.Namespace),
		RunSecurityProfile(pod.Namespace, pod.Name, credentials, loginRules...), "the policy's credentials")
}

// adoptPolicyCredentials makes the run's Pod own its credentials' Secrets and
// SecurityProfile, so they go with it even if gr8 doesn't. Best-effort: gr8 deletes
// them itself when the run ends.
func adoptPolicyCredentials(ctx context.Context, clientset kubernetes.Interface, pod *corev1.Pod, count int, profile bool) {
	if !profile {
		return
	}
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"ownerReferences": ownedBy(pod)}})
	for i := range count {
		_, _ = clientset.CoreV1().Secrets(pod.Namespace).Patch(ctx, CredentialSecretName(pod.Name, i),
			types.MergePatchType, patch, metav1.PatchOptions{})
	}
	_ = clientset.Discovery().RESTClient().Patch(types.MergePatchType).
		AbsPath(fmt.Sprintf(securityProfiles, pod.Namespace), pod.Name).Body(patch).Do(ctx).Error()
}

// deletePolicyCredentials removes a run's credentials' Secrets and SecurityProfile.
func deletePolicyCredentials(clientset kubernetes.Interface, pod *corev1.Pod, count int, profile bool) {
	if !profile {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range count {
		_ = clientset.CoreV1().Secrets(pod.Namespace).Delete(ctx, CredentialSecretName(pod.Name, i), metav1.DeleteOptions{})
	}
	_ = clientset.Discovery().RESTClient().Delete().
		AbsPath(fmt.Sprintf(securityProfiles, pod.Namespace), pod.Name).Do(ctx).Error()
}

func postObject(ctx context.Context, clientset kubernetes.Interface, collection string, object map[string]any, what string) error {
	body, err := json.Marshal(object)
	if err != nil {
		return err
	}
	err = clientset.Discovery().RESTClient().Post().AbsPath(collection).
		Body(body).SetHeader("Content-Type", "application/json").Do(ctx).Error()
	if err != nil {
		return clusterTrouble("apply "+what, err)
	}
	return nil
}

func deleteRunSandboxProfile(clientset kubernetes.Interface, namespace, pod string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = clientset.Discovery().RESTClient().Delete().AbsPath(sandboxProfiles, RunProfileName(namespace, pod)).Do(ctx).Error()
}

// deleteLegacyRunSandboxProfile deletes the SandboxProfile an older gr8 named as the
// Pod, only when it is this run's: its spec.run names the Pod and it selects namespace.
// Another user's run of the same name had a profile of the same name.
func deleteLegacyRunSandboxProfile(clientset kubernetes.Interface, namespace, pod string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rest := clientset.Discovery().RESTClient()
	raw, err := rest.Get().AbsPath(sandboxProfiles, pod).DoRaw(ctx)
	if err != nil {
		return
	}
	var profile struct {
		Metadata struct{ UID string }
		Spec     struct {
			Run               string
			NamespaceSelector struct{ MatchLabels map[string]string }
		}
	}
	if json.Unmarshal(raw, &profile) != nil || profile.Metadata.UID == "" ||
		profile.Spec.Run != pod || profile.Spec.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != namespace {
		return
	}
	uid := types.UID(profile.Metadata.UID)
	body, _ := json.Marshal(metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	_ = rest.Delete().AbsPath(sandboxProfiles, pod).Body(body).
		SetHeader("Content-Type", "application/json").Do(ctx).Error()
}
