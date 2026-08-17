package r1012hardlinkcreatedoversensitivefile

import (
	"testing"
	"time"

	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/objectcache"
	objectcachev1 "github.com/kubescape/node-agent/pkg/objectcache/v1"
	"github.com/kubescape/node-agent/pkg/rulemanager"
	celengine "github.com/kubescape/node-agent/pkg/rulemanager/cel"
	"github.com/kubescape/node-agent/pkg/rulemanager/cel/libraries/cache"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/rulelibrary/pkg/common"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
)

func TestR1012HardlinkCreatedOverSensitiveFile(t *testing.T) {
	ruleSpec, err := common.LoadRuleFromYAML("hardlink-created-over-sensitive-file.yaml")
	if err != nil {
		t.Fatalf("Failed to load rule: %v", err)
	}

	// Create a hardlink event
	e := &utils.StructEvent{
		Comm:        "test",
		Container:   "test",
		ContainerID: "test",
		EventType:   utils.HardlinkEventType,
		NewPath:     "test",
		OldPath:     "test",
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

	// Evaluate the rule - should not trigger for non-sensitive file
	ok, err := celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if ok {
		t.Fatalf("Rule evaluation should not trigger for non-sensitive file")
	}

	// Test with sensitive file path
	e.OldPath = "/etc/shadow"
	e.NewPath = "/etc/abc"

	ok, err = celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if !ok {
		t.Fatalf("Rule evaluation should trigger for sensitive file")
	}

	// Evaluate the message
	message, err := celEngine.EvaluateExpression(enrichedEvent, ruleSpec.Rules[0].Expressions.Message)
	if err != nil {
		t.Fatalf("Failed to evaluate message: %v", err)
	}
	expectedMessage := "Hardlink created over sensitive file: /etc/shadow - /etc/abc"
	if message != expectedMessage {
		t.Fatalf("Message evaluation failed. Expected: %s, Got: %s", expectedMessage, message)
	}

	// Evaluate the unique id
	uniqueId, err := celEngine.EvaluateExpression(enrichedEvent, ruleSpec.Rules[0].Expressions.UniqueID)
	if err != nil {
		t.Fatalf("Failed to evaluate unique id: %v", err)
	}
	expectedUniqueId := "test_/etc/shadow"
	if uniqueId != expectedUniqueId {
		t.Fatalf("Unique id evaluation failed. Expected: %s, Got: %s", expectedUniqueId, uniqueId)
	}

	// Test with another sensitive file
	e.OldPath = "/etc/sudoers"
	e.NewPath = "/etc/xyz"

	ok, err = celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if !ok {
		t.Fatalf("Rule evaluation should trigger for /etc/sudoers")
	}

	// Test with non-sensitive file (should not trigger)
	e.OldPath = "/etc/abc"
	e.NewPath = "/etc/xyz"

	ok, err = celEngine.EvaluateRule(enrichedEvent, ruleSpec.Rules[0].Expressions.RuleExpression)
	if err != nil {
		t.Fatalf("Failed to evaluate rule: %v", err)
	}
	if ok {
		t.Fatalf("Rule evaluation should not trigger for non-sensitive file")
	}

	// Test with profile - since profile is optional, we can test policy validation
	profile := objCache.GetApplicationProfile("test")
	if profile == nil {
		profile = &v1beta1.ApplicationProfile{}
		profile.Spec.Containers = append(profile.Spec.Containers, v1beta1.ApplicationProfileContainer{
			Name: "test",
			PolicyByRuleId: map[string]v1beta1.RulePolicy{
				"R1012": {
					AllowedProcesses: []string{"/usr/sbin/groupadd"},
				},
			},
		})
	}

	objCache.SetApplicationProfile(profile)

	// Test with whitelisted process
	e.Comm = "/usr/sbin/groupadd"
	e.OldPath = "/etc/shadow"
	e.NewPath = "/etc/abc"

	v := rulemanager.NewRulePolicyValidator(objCache)
	ok, err = v.Validate(ruleSpec.Rules[0].ID, e.Comm, &objectcache.ProjectedContainerProfile{PolicyByRuleId: profile.Spec.Containers[0].PolicyByRuleId})
	if err != nil {
		t.Fatalf("Failed to validate rule policy: %v", err)
	}
	if !ok {
		t.Fatalf("Rule policy validation should return true for whitelisted process")
	}
}

// TestR1012DistroCredentialHardlinks covers hardlinks created over distro-specific
// cluster-credential files (rke2/k3s/k0s/MicroK8s/OpenShift), not just shadow/sudoers.
func TestR1012DistroCredentialHardlinks(t *testing.T) {
	ruleSpec, err := common.LoadRuleFromYAML("hardlink-created-over-sensitive-file.yaml")
	if err != nil {
		t.Fatalf("Failed to load rule: %v", err)
	}
	tests := []struct {
		name      string
		oldPath   string
		whitelist string
		want      bool
	}{
		{"rke2 server tls", "/var/lib/rancher/rke2/server/tls/server-ca.crt", "", true},
		{"k3s kubeconfig", "/etc/rancher/k3s/k3s.yaml", "", true},
		{"k0s config", "/etc/k0s/k0s.yaml", "", true},
		{"microk8s certs", "/var/snap/microk8s/current/certs/ca.crt", "", true},
		{"kubeadm pki", "/etc/kubernetes/pki/ca.key", "", true},
		{"shadow still covered", "/etc/shadow", "", true},
		{"non-sensitive", "/tmp/x", "", false},
		{"whitelisted k0s config", "/etc/k0s/k0s.yaml", "/etc/k0s/k0s.yaml", false},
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
				Comm: "test", Container: "test", ContainerID: "test",
				EventType: utils.HardlinkEventType, OldPath: tt.oldPath, NewPath: "/tmp/link",
			}}
			got, err := celEngine.EvaluateRule(ev, ruleSpec.Rules[0].Expressions.RuleExpression)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if got != tt.want {
				t.Errorf("oldPath %q: want %v got %v", tt.oldPath, tt.want, got)
			}
		})
	}
}
