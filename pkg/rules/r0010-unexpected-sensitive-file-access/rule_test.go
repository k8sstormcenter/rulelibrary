package r0010unexpectedsensitivefileaccess

import (
	"testing"
	"time"

	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/objectcache"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"

	objectcachev1 "github.com/kubescape/node-agent/pkg/objectcache/v1"
	celengine "github.com/kubescape/node-agent/pkg/rulemanager/cel"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel/libraries/cache"
	"github.com/kubescape/rulelibrary/pkg/common"
)

func TestR0010UnexpectedSensitiveFileAccess(t *testing.T) {
	ruleSpec, err := common.LoadRuleFromYAML("unexpected-sensitive-file-access.yaml")
	if err != nil {
		t.Fatalf("Failed to load rule: %v", err)
	}

	// Create a file access event to sensitive file
	e := &utils.StructEvent{
		Comm:        "test-process",
		Container:   "test",
		ContainerID: "test",
		EventType:   utils.OpenEventType,
		Flags:       []string{"O_RDONLY"},
		Path:        "/etc/shadow",
		Pid:         1234,
	}

	objCache := &objectcachev1.RuleObjectCacheMock{
		ContainerIDToSharedData: maps.NewSafeMap[string, *objectcache.WatchedContainerData](),
	}

	objCache.SetSharedContainerData("test", &objectcache.WatchedContainerData{
		ContainerType: objectcache.Container,
		ContainerInfos: map[objectcache.ContainerType][]objectcache.ContainerInfo{
			objectcache.Container: {
				{
					Name: "test",
				},
			},
		},
	})

	celEngine, err := celengine.NewCEL(objCache, config.Config{
		CelConfigCache: cache.FunctionCacheConfig{
			MaxSize: 1000,
			TTL:     1 * time.Microsecond,
		},
	})
	if err != nil {
		t.Fatalf("Failed to create CEL engine: %v", err)
	}

	// Serialize event
	enrichedEvent := &events.EnrichedEvent{
		Event: e,
	}

	// Test without profile - should trigger alert for sensitive file
	ok, err := celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if !ok {
		t.Fatalf("Rule evaluation failed - should have detected sensitive file access")
	}

	// Evaluate the message
	message, err := celEngine.EvaluateExpression(enrichedEvent, ruleSpec.Rules[0].Expressions.Message)
	if err != nil {
		t.Fatalf("Failed to evaluate message: %v", err)
	}
	if message != "Unexpected sensitive file access: /etc/shadow by process test-process" {
		t.Fatalf("Message evaluation failed, got: %s", message)
	}

	// Evaluate the unique id
	uniqueId, err := celEngine.EvaluateExpression(enrichedEvent, ruleSpec.Rules[0].Expressions.UniqueID)
	if err != nil {
		t.Fatalf("Failed to evaluate unique id: %v", err)
	}
	if uniqueId != "test-process_/etc/shadow" {
		t.Fatalf("Unique id evaluation failed, got: %s", uniqueId)
	}

	// Sleep for 1 millisecond to make sure the cache is expired
	time.Sleep(1 * time.Millisecond)

	// Test with whitelisted sensitive file in profile
	profile := objCache.GetApplicationProfile("test")
	if profile == nil {
		profile = &v1beta1.ApplicationProfile{}
		profile.Spec.Containers = append(profile.Spec.Containers, v1beta1.ApplicationProfileContainer{
			Name: "test",
			Opens: []v1beta1.OpenCalls{
				{
					Path:  "/etc/shadow",
					Flags: []string{"O_RDONLY"},
				},
			},
		})

		objCache.SetApplicationProfile(profile)
	}

	ok, err = celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if ok {
		t.Fatalf("Rule evaluation should have failed since sensitive file is whitelisted")
	}

	// Test with non-sensitive file (should not trigger)
	e.Path = "/tmp/test.txt"

	ok, err = celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if ok {
		t.Fatalf("Rule evaluation should have failed for non-sensitive file")
	}
}

// TestR0010DistroCredentialPaths covers cluster-credential/kubeconfig paths whose
// absolute location varies by distribution (rke2, k3s, k0s, MicroK8s, OpenShift,
// kubeadm). An SBOB authored on one distro must still alert on another distro's
// credential paths; a whitelisted path must not fire.
func TestR0010DistroCredentialPaths(t *testing.T) {
	ruleSpec, err := common.LoadRuleFromYAML("unexpected-sensitive-file-access.yaml")
	if err != nil {
		t.Fatalf("Failed to load rule: %v", err)
	}

	tests := []struct {
		name      string
		path      string
		whitelist string // if set, path is added to the profile Opens
		want      bool
	}{
		{"rke2 kubeconfig", "/etc/rancher/rke2/rke2.yaml", "", true},
		{"rke2 node token", "/var/lib/rancher/rke2/server/token", "", true},
		{"rke2 server tls", "/var/lib/rancher/rke2/server/tls/server-ca.crt", "", true},
		{"k3s kubeconfig", "/etc/rancher/k3s/k3s.yaml", "", true},
		{"k3s node token", "/var/lib/rancher/k3s/server/token", "", true},
		{"k0s admin conf", "/var/lib/k0s/pki/admin.conf", "", true},
		{"k0s config", "/etc/k0s/k0s.yaml", "", true},
		{"microk8s creds", "/var/snap/microk8s/current/credentials/client.config", "", true},
		{"microk8s certs", "/var/snap/microk8s/current/certs/ca.crt", "", true},
		{"kubeadm admin conf", "/etc/kubernetes/admin.conf", "", true},
		{"kubeadm pki", "/etc/kubernetes/pki/ca.key", "", true},
		{"openshift static pods", "/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets", "", true},
		{"kubelet pki", "/var/lib/kubelet/pki/kubelet-client-current.pem", "", true},
		{"shadow still covered", "/etc/shadow", "", true},
		{"non-sensitive not covered", "/etc/hostname", "", false},
		{"rke2 sibling not matched", "/etc/rancher/rke2other", "", false}, // dir-prefix boundary
		{"whitelisted rke2 kubeconfig", "/etc/rancher/rke2/rke2.yaml", "/etc/rancher/rke2/rke2.yaml", false},
		{"whitelisted k0s admin", "/var/lib/k0s/pki/admin.conf", "/var/lib/k0s/pki/admin.conf", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objCache := &objectcachev1.RuleObjectCacheMock{
				ContainerIDToSharedData: maps.NewSafeMap[string, *objectcache.WatchedContainerData](),
			}
			objCache.SetSharedContainerData("test", &objectcache.WatchedContainerData{
				ContainerType: objectcache.Container,
				ContainerInfos: map[objectcache.ContainerType][]objectcache.ContainerInfo{
					objectcache.Container: {{Name: "test"}},
				},
			})
			if tt.whitelist != "" {
				p := &v1beta1.ApplicationProfile{}
				p.Spec.Containers = append(p.Spec.Containers, v1beta1.ApplicationProfileContainer{
					Name:  "test",
					Opens: []v1beta1.OpenCalls{{Path: tt.whitelist, Flags: []string{"O_RDONLY"}}},
				})
				objCache.SetApplicationProfile(p)
			}
			celEngine, err := celengine.NewCEL(objCache, config.Config{
				CelConfigCache: cache.FunctionCacheConfig{MaxSize: 1000, TTL: 1 * time.Microsecond},
			})
			if err != nil {
				t.Fatalf("Failed to create CEL engine: %v", err)
			}
			ev := &events.EnrichedEvent{Event: &utils.StructEvent{
				Comm: "test-process", Container: "test", ContainerID: "test",
				EventType: utils.OpenEventType, Flags: []string{"O_RDONLY"}, Path: tt.path, Pid: 1234,
			}}
			got, err := celEngine.EvaluateRule(ev, ruleSpec.Rules[0].Expressions.RuleExpression)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if got != tt.want {
				t.Errorf("path %q: want trigger=%v got=%v", tt.path, tt.want, got)
			}
		})
	}
}
