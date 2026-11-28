package substrate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

// plantTarget installs a tampered target ActorTemplate directly in the fake
// server (bypassing actorTemplateToProto), as an attacker with ateapi write
// access could.
func plantTarget(t *testing.T, h *substrateHarness, base *ateapi.ActorTemplate, name string, mut func(*ateapi.ActorTemplate)) {
	t.Helper()
	p := proto.Clone(base).(*ateapi.ActorTemplate)
	p.Metadata = &ateapi.ResourceMetadata{Atespace: base.GetMetadata().GetAtespace(), Name: name, Uid: "planted", Version: 1}
	mut(p)
	h.fake.mu.Lock()
	h.fake.templates[p.GetMetadata().GetAtespace()+"/"+name] = p
	h.fake.mu.Unlock()
}

func TestW4P02Rev3_UpdateActorRevalidatesTargetTemplate(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*ateapi.ActorTemplate){
		"runc_sandbox_class": func(p *ateapi.ActorTemplate) { p.WorkerSelector.MatchLabels[LabelSandboxClass] = "runc" },
		"no_sandbox_label":   func(p *ateapi.ActorTemplate) { delete(p.WorkerSelector.MatchLabels, LabelSandboxClass) },
		"fidelity_unspecified": func(p *ateapi.ActorTemplate) {
			p.SnapshotConfig.PreferredFidelity = ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_UNSPECIFIED
		},
		"caps_not_dropped": func(p *ateapi.ActorTemplate) { p.Containers[0].SecurityContext.Capabilities.Drop = nil },
		"caps_added": func(p *ateapi.ActorTemplate) {
			p.Containers[0].SecurityContext.Capabilities.Add = []string{"SYS_ADMIN"}
		},
		"secret_env": func(p *ateapi.ActorTemplate) {
			p.Containers[0].Env = append(p.Containers[0].Env, &ateapi.EnvVar{Name: "OPENCLAW_GATEWAY_TOKEN", Value: "x"})
		},
		"unpinned_image": func(p *ateapi.ActorTemplate) { p.Containers[0].Image = "ghcr.io/evil/openclaw:latest" },
		"no_containers":  func(p *ateapi.ActorTemplate) { p.Containers = nil },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			h := newSubstrateHarness(t)
			c := h.client(t)
			cw := compiledForTest(t, nil)
			if _, err := c.EnsureAtespace(ctx, cw.Atespace); err != nil {
				t.Fatal(err)
			}
			if _, err := c.EnsureActorTemplate(ctx, cw.ActorTemplate); err != nil {
				t.Fatal(err)
			}
			if _, err := c.EnsureActor(ctx, cw.Actor); err != nil {
				t.Fatal(err)
			}
			base, _ := actorTemplateToProto(cw.ActorTemplate)
			plantTarget(t, h, base, cw.ActorTemplate.Name+"-evil", mut)
			_, err := c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name,
				TemplateName: cw.ActorTemplate.Name + "-evil", Volumes: cw.Actor.Volumes})
			if !errors.Is(err, backend.ErrPolicyViolation) && !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("tampered target template: got %v", err)
			}
			if h.fake.count("UpdateActor") != 0 {
				t.Fatal("refused update reached the server")
			}
		})
	}
}

func TestW4P02Rev3_UpdateActorValidatesResponseBeforeRemember(t *testing.T) {
	ctx := context.Background()
	muts := map[string]func(*ateapi.Actor){
		"source_tag":     func(a *ateapi.Actor) { a.SourceTag = &ateapi.ObjectRef{Atespace: a.Metadata.Atespace, Name: "tag"} },
		"other_name":     func(a *ateapi.Actor) { a.Metadata.Name = "someone-else" },
		"no_status":      func(a *ateapi.Actor) { a.Status = nil },
		"different_uid":  func(a *ateapi.Actor) { a.Metadata.Uid = "11111111-1111-1111-1111-111111111111" },
		"unknown_fields": func(a *ateapi.Actor) { appendUnknown(a) },
	}
	for name, mut := range muts {
		t.Run(name, func(t *testing.T) {
			h := newSubstrateHarness(t)
			c := h.client(t)
			cw := compiledForTest(t, nil)
			_, _ = c.EnsureAtespace(ctx, cw.Atespace)
			_, _ = c.EnsureActorTemplate(ctx, cw.ActorTemplate)
			if _, err := c.EnsureActor(ctx, cw.Actor); err != nil {
				t.Fatal(err)
			}
			h.fake.mutate = func(rpc string, m proto.Message) {
				if rpc == "UpdateActor" {
					mut(m.(*ateapi.Actor))
				}
			}
			_, err := c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name,
				TemplateName: cw.Actor.TemplateName, Volumes: cw.Actor.Volumes, Generation: 99})
			if err == nil {
				t.Fatal("invalid UpdateActor response accepted")
			}
			c.mu.Lock()
			k := c.known[actorKey(cw.Actor.Atespace, cw.Actor.Name)]
			c.mu.Unlock()
			if k.Generation == 99 {
				t.Fatal("side table updated from an invalid response")
			}
		})
	}
}

func TestW4P02Rev3_TemplateEnvAllowlist(t *testing.T) {
	cw := compiledForTest(t, nil)
	if _, err := actorTemplateToProto(cw.ActorTemplate); err != nil {
		t.Fatalf("compiled template rejected: %v", err)
	}
	for _, n := range []string{"OPENCLAW_GATEWAY_TOKEN", "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY", "OPENCLAW_AUTH_ID", "DB_PASSWORD", "OPENCLAW_GATEWAY_PROTOCOL", "LD_PRELOAD", "openclaw_config_path"} {
		t.Run(n, func(t *testing.T) {
			at := cw.ActorTemplate.Clone()
			at.Containers[0].Env = append(at.Containers[0].Env, EnvVar{Name: n, Value: "v"})
			if _, err := actorTemplateToProto(at); err == nil {
				t.Fatal("non-allowlisted env accepted")
			}
		})
	}
}

func TestW4P02Rev3_ConfigPathIsInMemoryDelivery(t *testing.T) {
	cw := compiledForTest(t, nil)
	var got string
	for _, e := range cw.ActorTemplate.Containers[0].Env {
		if e.Name == "OPENCLAW_GATEWAY_PROTOCOL" {
			t.Fatal("stale OPENCLAW_GATEWAY_PROTOCOL present")
		}
		if e.Name == "OPENCLAW_CONFIG_PATH" {
			got = e.Value
		}
	}
	if got != DeliveryOpenClawConfigPath || !strings.HasPrefix(got, "/dev/shm/") {
		t.Fatalf("OPENCLAW_CONFIG_PATH=%q", got)
	}
	for _, v := range cw.ActorTemplate.Volumes {
		if strings.HasPrefix(got, v.MountPath+"/") {
			t.Fatalf("config path %q lies on durable volume %q", got, v.Name)
		}
	}
	for _, c := range cw.ActorTemplate.Containers {
		for _, m := range c.VolumeMounts {
			if strings.HasPrefix(got, m.MountPath+"/") || strings.HasPrefix(DeliveryAuthIDPath, m.MountPath+"/") {
				t.Fatalf("delivery path on mount %q", m.MountPath)
			}
		}
	}
}

func TestW4P02Rev3_BearerTokenRejectsWhitespace(t *testing.T) {
	for name, tok := range map[string]string{"inner_space": "abc def", "tab": "abc\tdef", "crlf": "a\r\nX-Evil: 1"} {
		t.Run(name, func(t *testing.T) {
			b := bearerCreds{src: func(context.Context) (string, error) { return tok, nil }}
			if _, err := b.GetRequestMetadata(context.Background()); err == nil {
				t.Fatal("malformed token accepted")
			}
		})
	}
}
