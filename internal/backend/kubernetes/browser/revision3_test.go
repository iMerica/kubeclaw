package browser

// Revision 3 tests: B1 (no TCP DevTools listener), pipe transport with persistent sessions,
// broker TLS volume, image pins.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
)

func r3Compile(t *testing.T, pod bool) *CompiledBrowser {
	t.Helper()
	cfg := Config{BrokerImage: testBrokerImage}
	if pod {
		cfg.Topology = TopologyRuntimeClassPod
		cfg.AtenetEgressRoutingAsserted = true
	}
	c, err := Compile(sampleBrowserIntent(true), cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return c
}

// --- B1: no TCP DevTools listener anywhere ---

func TestR3B1NoTCPDevToolsListenerConfigured(t *testing.T) {
	for _, pod := range []bool{false, true} {
		c := r3Compile(t, pod)
		var cmd, args []string
		var ports int
		if pod {
			ch := c.Pod.Spec.Containers[0]
			cmd, args, ports = ch.Command, ch.Args, len(ch.Ports)
		} else {
			ch := c.ActorTemplate.Containers[0]
			cmd, args, ports = ch.Command, ch.Args, len(ch.Ports)
		}
		if ports != 0 {
			t.Fatalf("chromium declares container ports")
		}
		if !slices.Equal(cmd, ChromiumLauncherCommand) {
			t.Fatalf("chromium command is not the pipe launcher: %v", cmd)
		}
		if !slices.Contains(args, "--remote-debugging-pipe") {
			t.Fatalf("chromium args lack --remote-debugging-pipe: %v", args)
		}
		for _, a := range append(slices.Clone(cmd), args...) {
			l := strings.ToLower(a)
			for _, bad := range []string{"remote-debugging-port", "remote-debugging-address", "remote-allow-origins", "9222", "socat", "run.sh"} {
				if strings.Contains(l, bad) {
					t.Fatalf("chromium command/args contain %q: %q", bad, a)
				}
			}
		}
	}

	appendArgs := func(extra ...string) func(c *CompiledBrowser) {
		return func(c *CompiledBrowser) {
			c.ActorTemplate.Containers[0].Args = append(c.ActorTemplate.Containers[0].Args, extra...)
		}
	}
	cases := map[string]func(c *CompiledBrowser){
		"--remote-debugging-port=9222":                 appendArgs("--remote-debugging-port=9222"),
		"--remote-debugging-port=0 (ephemeral port)":   appendArgs("--remote-debugging-port=0"),
		"--remote-debugging-address=127.0.0.1":         appendArgs("--remote-debugging-address=127.0.0.1"),
		"--remote-allow-origins=http://127.0.0.1:9222": appendArgs("--remote-allow-origins=http://127.0.0.1:9222"),
		"--remote-allow-origins=*":                     appendArgs("--remote-allow-origins=*"),
		"-remote-debugging-port=9222 (single dash)":    appendArgs("-remote-debugging-port=9222"),
		"--remote-debugging-socket-name=x":             appendArgs("--remote-debugging-socket-name=x"),
		"duplicate --remote-debugging-pipe":            appendArgs("--remote-debugging-pipe"),
		"missing --remote-debugging-pipe": func(c *CompiledBrowser) {
			a := c.ActorTemplate.Containers[0].Args
			c.ActorTemplate.Containers[0].Args = slices.DeleteFunc(slices.Clone(a), func(s string) bool { return s == "--remote-debugging-pipe" })
		},
		"direct headless-shell without pipe fds": func(c *CompiledBrowser) {
			c.ActorTemplate.Containers[0].Command = []string{HeadlessShellBinary}
		},
		"launcher script with socat bridge": func(c *CompiledBrowser) {
			c.ActorTemplate.Containers[0].Command = []string{"/bin/sh", "-c", ChromiumLauncherScript + "\nsocat TCP-LISTEN:9222,fork STDIO", ChromiumLauncherName}
		},
		"chromium declares port 9222": func(c *CompiledBrowser) {
			c.ActorTemplate.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: RawCDPPort}}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := r3Compile(t, false)
			mut(c)
			if err := AuditCompiledBrowser(c); err == nil {
				t.Fatalf("expected audit to reject %q", name)
			}
		})
	}
}

// TestR3B1LauncherScriptLiveFIFOs runs the real ChromiumLauncherScript with /bin/sh against a fake
// headless-shell that echoes fd 3 to fd 4, and drives it through OpenChromiumPipe. This proves the
// launcher wires CDP to fds 3/4 over FIFOs, passes --remote-debugging-pipe, and opens no socket.
func TestR3B1LauncherScriptLiveFIFOs(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("no mkfifo")
	}
	dir := t.TempDir()
	pipeDir := filepath.Join(dir, "cdp")
	if err := os.Mkdir(pipeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "headless-shell")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argsFile+"\nexec cat <&3 >&4\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(ChromiumLauncherScript, CDPPipeMountPath, pipeDir)
	script = strings.ReplaceAll(script, HeadlessShellBinary, fake)
	c := r3Compile(t, false)
	cmd := exec.Command("/bin/sh", "-c", script, ChromiumLauncherName)
	cmd.Args = append(cmd.Args, c.ActorTemplate.Containers[0].Args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ch, err := OpenChromiumPipe(ctx, pipeDir)
	if err != nil {
		t.Fatalf("OpenChromiumPipe: %v", err)
	}
	defer ch.Close()
	// The echo "response" carries our id, so the round trip completes over the FIFOs.
	if _, err := ch.Version(ctx); err != nil {
		t.Fatalf("round trip over launcher FIFOs failed: %v", err)
	}
	got, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(got), "--remote-debugging-pipe") || strings.Contains(string(got), "remote-debugging-port") {
		t.Fatalf("launcher passed unexpected args: %s", got)
	}
}

func TestR3OpenChromiumPipeRejectsNonFIFOs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "in"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "real-out"), 0o600); err != nil {
		t.Skip("mkfifo unsupported")
	}
	if err := os.Symlink(filepath.Join(dir, "real-out"), filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := OpenChromiumPipe(ctx, dir); err == nil {
		t.Fatal("expected regular-file/symlink FIFOs to be refused")
	}
}

// --- Pipe client: persistent sessions, context translation, ownership ---

type fakePipeChromium struct {
	mu      sync.Mutex
	frames  []map[string]any
	attachN int
}

func (f *fakePipeChromium) serve(r io.Reader, w io.Writer) {
	br := bufio.NewReader(r)
	for {
		frame, err := br.ReadBytes(0)
		if err != nil {
			return
		}
		var msg map[string]any
		if json.Unmarshal(frame[:len(frame)-1], &msg) != nil {
			continue
		}
		f.mu.Lock()
		f.frames = append(f.frames, msg)
		f.mu.Unlock()
		params, _ := msg["params"].(map[string]any)
		var result any = map[string]any{}
		switch msg["method"] {
		case "Target.createBrowserContext":
			result = map[string]any{"browserContextId": "REALCTX1"}
		case "Target.getTargets":
			result = map[string]any{"targetInfos": []map[string]any{
				{"targetId": "T1", "type": "page", "url": "https://example.com/", "browserContextId": "REALCTX1"},
				{"targetId": "T2", "type": "page", "url": "https://example.com/", "browserContextId": "OTHERCTX"},
			}}
		case "Target.attachToTarget":
			f.mu.Lock()
			f.attachN++
			f.mu.Unlock()
			result = map[string]any{"sessionId": "S-" + params["targetId"].(string)}
		}
		resp := map[string]any{"id": msg["id"], "result": result}
		if sid, ok := msg["sessionId"]; ok {
			resp["sessionId"] = sid
		}
		b, _ := json.Marshal(resp)
		_, _ = w.Write(append(b, 0))
	}
}

func (f *fakePipeChromium) snapshot() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.frames)
}

func newPipeChromium(t *testing.T) (*Chromium, *fakePipeChromium) {
	t.Helper()
	toChromeR, toChromeW := io.Pipe()
	fromChromeR, fromChromeW := io.Pipe()
	fake := &fakePipeChromium{}
	go fake.serve(toChromeR, fromChromeW)
	c := NewChromiumPipe(fromChromeR, toChromeW)
	t.Cleanup(func() { _ = c.Close(); _ = fromChromeW.Close() })
	if err := c.BindBrowserContext(context.Background(), "bc-a"); err != nil {
		t.Fatal(err)
	}
	return c, fake
}

func TestR3PipeClientPersistentSessionAndContextScoping(t *testing.T) {
	ctx := context.Background()
	c, fake := newPipeChromium(t)
	ev, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "sess-a", BrowserContextID: "bc-a", Auth: SessionAuth{BearerToken: "t"},
		AllowedHosts: []string{r2BrokerHost}, AllowedTargetHosts: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	canon := func(raw string) CDPCommandRequest {
		cmd, err := ev.CanonicalizeCDPCommand(ctx, []byte(raw))
		if err != nil {
			t.Fatalf("canonicalize %s: %v", raw, err)
		}
		return cmd
	}

	t.Run("one persistent flat session reused across chained commands", func(t *testing.T) {
		for _, raw := range []string{
			`{"id":1,"method":"Runtime.evaluate","targetId":"T1","params":{"expression":"document.body"}}`,
			`{"id":2,"method":"Runtime.callFunctionOn","targetId":"T1","params":{"functionDeclaration":"function(){return this.tagName}","objectId":"obj-1"}}`,
			`{"id":3,"method":"Runtime.getProperties","targetId":"T1","params":{"objectId":"obj-1"}}`,
		} {
			resp, err := c.ExecuteCDP(ctx, "bc-a", canon(raw))
			if err != nil || resp.Error != nil {
				t.Fatalf("ExecuteCDP: %v %+v", err, resp.Error)
			}
		}
		if fake.attachN != 1 {
			t.Fatalf("expected exactly one Target.attachToTarget, got %d", fake.attachN)
		}
		for _, fr := range fake.snapshot() {
			if strings.HasPrefix(fr["method"].(string), "Runtime.") && fr["sessionId"] != "S-T1" {
				t.Fatalf("command not sent on the persistent session: %v", fr)
			}
		}
	})

	t.Run("client ids are mapped back", func(t *testing.T) {
		resp, err := c.ExecuteCDP(ctx, "bc-a", canon(`{"id":77,"method":"Page.enable","targetId":"T1"}`))
		if err != nil || resp.ID != 77 {
			t.Fatalf("expected id 77, got %+v %v", resp, err)
		}
	})

	t.Run("logical context translated to Chromium context", func(t *testing.T) {
		if _, err := c.ExecuteCDP(ctx, "bc-a", canon(`{"id":4,"method":"Storage.getCookies"}`)); err != nil {
			t.Fatal(err)
		}
		frames := fake.snapshot()
		last := frames[len(frames)-1]
		if p := last["params"].(map[string]any); p["browserContextId"] != "REALCTX1" {
			t.Fatalf("expected REALCTX1, got %v", p)
		}
	})

	t.Run("target in another Chromium context rejected before any command is sent", func(t *testing.T) {
		before := len(fake.snapshot())
		_, err := c.ExecuteCDP(ctx, "bc-a", CDPCommandRequest{ID: 5, Method: "Runtime.evaluate", TargetID: "T2", Params: json.RawMessage(`{"expression":"1"}`)})
		if !errors.Is(err, ErrBrokerForbidden) {
			t.Fatalf("expected ErrBrokerForbidden, got %v", err)
		}
		for _, fr := range fake.snapshot()[before:] {
			if fr["method"] != "Target.getTargets" {
				t.Fatalf("unexpected frame sent for foreign target: %v", fr)
			}
		}
	})

	t.Run("non-allowlisted method rejected by upstream too", func(t *testing.T) {
		for _, m := range []string{"Target.exposeDevToolsProtocol", "Target.attachToTarget", "Target.sendMessageToTarget"} {
			if _, err := c.ExecuteCDP(ctx, "bc-a", CDPCommandRequest{ID: 6, Method: m, Params: json.RawMessage(`{}`)}); !errors.Is(err, ErrBrokerForbidden) {
				t.Fatalf("%s: expected ErrBrokerForbidden, got %v", m, err)
			}
		}
	})

	t.Run("unbound logical context rejected", func(t *testing.T) {
		if _, err := c.ListTargets(ctx, "bc-other"); !errors.Is(err, ErrBrokerForbidden) {
			t.Fatalf("expected ErrBrokerForbidden, got %v", err)
		}
	})

	t.Run("ListTargets hides foreign contexts and real IDs", func(t *testing.T) {
		ts, err := c.ListTargets(ctx, "bc-a")
		if err != nil || len(ts) != 1 || ts[0].ID != "T1" || ts[0].BrowserContextID != "bc-a" {
			t.Fatalf("unexpected targets %+v %v", ts, err)
		}
	})
}

// --- Broker TLS volume, broker volume isolation, image pins ---

func TestR3BrokerTLSVolumeAndVolumeIsolation(t *testing.T) {
	for _, pod := range []bool{false, true} {
		c := r3Compile(t, pod)
		if err := AuditCompiledBrowser(c); err != nil {
			t.Fatalf("baseline audit: %v", err)
		}
	}
	cases := map[string]func() *CompiledBrowser{
		"pod broker mounts shared tmp (profile)": func() *CompiledBrowser {
			c := r3Compile(t, true)
			b := &c.Pod.Spec.Containers[1]
			b.VolumeMounts = append(b.VolumeMounts, corev1.VolumeMount{Name: TmpVolumeName, MountPath: TmpMountPath})
			return c
		},
		"pod chromium mounts broker-tls": func() *CompiledBrowser {
			c := r3Compile(t, true)
			ch := &c.Pod.Spec.Containers[0]
			ch.VolumeMounts = append(ch.VolumeMounts, corev1.VolumeMount{Name: BrokerTLSVolumeName, MountPath: BrokerTLSMountPath, ReadOnly: true})
			return c
		},
		"pod broker-tls mounted read-write": func() *CompiledBrowser {
			c := r3Compile(t, true)
			c.Pod.Spec.Containers[1].VolumeMounts[1].ReadOnly = false
			return c
		},
		"pod broker-tls adds Secret source": func() *CompiledBrowser {
			c := r3Compile(t, true)
			v := &c.Pod.Spec.Volumes[3]
			v.Projected.Sources = append(v.Projected.Sources, corev1.VolumeProjection{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "agent-creds"}}})
			return c
		},
		"pod broker-tls signer swapped": func() *CompiledBrowser {
			c := r3Compile(t, true)
			c.Pod.Spec.Volumes[3].Projected.Sources[0].PodCertificate.SignerName = "kubernetes.io/kube-apiserver-client"
			return c
		},
		"pod broker-tls replaced by Secret volume": func() *CompiledBrowser {
			c := r3Compile(t, true)
			c.Pod.Spec.Volumes[3].VolumeSource = corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "x"}}
			return c
		},
		"pod cdp-pipe on disk medium": func() *CompiledBrowser {
			c := r3Compile(t, true)
			c.Pod.Spec.Volumes[2].EmptyDir.Medium = corev1.StorageMediumDefault
			return c
		},
		"actor BrokerTLS missing": func() *CompiledBrowser {
			c := r3Compile(t, false)
			c.ActorTemplate.BrokerTLS = nil
			return c
		},
		"actor BrokerTLS trust signer swapped": func() *CompiledBrowser {
			c := r3Compile(t, false)
			c.ActorTemplate.BrokerTLS.TrustSignerName = "evil.example/any"
			return c
		},
		"actor broker mounts tmp": func() *CompiledBrowser {
			c := r3Compile(t, false)
			b := &c.ActorTemplate.Containers[1]
			b.VolumeMounts = append(b.VolumeMounts, substrate.VolumeMount{Name: TmpVolumeName, MountPath: TmpMountPath})
			return c
		},
		"actor chromium missing cdp-pipe mount": func() *CompiledBrowser {
			c := r3Compile(t, false)
			c.ActorTemplate.Containers[0].VolumeMounts = c.ActorTemplate.Containers[0].VolumeMounts[:2]
			return c
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			if err := AuditCompiledBrowser(mut()); err == nil {
				t.Fatalf("expected audit rejection for %q", name)
			}
		})
	}
}

func TestR3ImagePins(t *testing.T) {
	attacker := "ghcr.io/attacker/chromedp/headless-shell@sha256:" + strings.Repeat("a", 64)
	t.Run("audit rejects non-pinned chromium image", func(t *testing.T) {
		c := r3Compile(t, false)
		c.ActorTemplate.Containers[0].Image = attacker
		if AuditCompiledBrowser(c) == nil {
			t.Fatal("expected rejection")
		}
	})
	t.Run("compile rejects non-pinned chromium image", func(t *testing.T) {
		if _, err := Compile(sampleBrowserIntent(true), Config{BrokerImage: testBrokerImage, ChromiumImage: attacker}, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected rejection")
		}
	})
	for name, img := range map[string]string{
		"empty-input digest":   BrokerImageRepository + "@sha256:" + emptySHA256,
		"foreign repository":   "ghcr.io/attacker/kubeclaw-cdp-broker@sha256:" + strings.Repeat("b", 64),
		"tag only":             BrokerImageRepository + ":latest",
		"repository prefix":    BrokerImageRepository + "-evil@sha256:" + strings.Repeat("b", 64),
		"uppercase hex digest": BrokerImageRepository + "@sha256:" + strings.Repeat("B", 64),
	} {
		t.Run("broker image "+name, func(t *testing.T) {
			if _, err := Compile(sampleBrowserIntent(true), Config{BrokerImage: img}, backend.ApplyOptions{}); err == nil {
				t.Fatalf("expected compile rejection for %q", img)
			}
			c := r3Compile(t, true)
			c.Pod.Spec.Containers[1].Image = img
			if AuditCompiledBrowser(c) == nil {
				t.Fatalf("expected audit rejection for %q", img)
			}
		})
	}
	t.Run("compile requires broker image while release pin is unset", func(t *testing.T) {
		if PinnedBrokerImageDigest != "" {
			t.Skip("release pin set")
		}
		_, err := Compile(sampleBrowserIntent(true), Config{}, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported, got %v", err)
		}
	})
	t.Run("release readiness fails until the broker digest is pinned (C-10 follow-up)", func(t *testing.T) {
		if PinnedBrokerImageDigest == "" && ValidateReleaseReadiness() == nil {
			t.Fatal("ValidateReleaseReadiness must fail while PinnedBrokerImageDigest is empty")
		}
	})
}
