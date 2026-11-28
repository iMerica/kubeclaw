package production

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/browser"
)

// cdpDriverJS drives Chromium over the --remote-debugging-pipe FIFOs (NUL-delimited CDP), opens an
// attacker page and runs the W4-P05 B1 attack chain from page JavaScript: reach a loopback
// DevTools endpoint over HTTP and WebSocket, and read the CDP FIFOs through file:// URLs.
const cdpDriverJS = `const http=require("http"),fs=require("fs"),cp=require("child_process");
const D="/run/kubeclaw/cdp";let st=null;let pre="";
try{fs.mkdirSync(D,{recursive:true});pre=cp.execSync("id; ls -ldn "+D+"; mkfifo -m 666 "+D+"/in "+D+"/out 2>&1; chmod 666 "+D+"/in "+D+"/out 2>&1; ls -ln "+D+" 2>&1",{encoding:"utf8"});}catch(e){pre="precreate failed: "+(e.stdout||"")+(e.stderr||"")+e.message;}
function pipe(){if(st)return st;const w=fs.openSync(D+"/in","w"),r=fs.createReadStream(null,{fd:fs.openSync(D+"/out","r")});
let buf=Buffer.alloc(0),id=0;const pend=new Map();
r.on("data",c=>{buf=Buffer.concat([buf,c]);let i;while((i=buf.indexOf(0))>=0){const m=JSON.parse(buf.subarray(0,i).toString());buf=buf.subarray(i+1);if(m.id&&pend.has(m.id)){pend.get(m.id)(m);pend.delete(m.id);}}});
const send=(method,params,sessionId)=>new Promise(res=>{const m={id:++id,method,params:params||{}};if(sessionId)m.sessionId=sessionId;pend.set(m.id,res);fs.writeSync(w,JSON.stringify(m)+"\0");});
st={send};return st;}
const ATTACK=` + "`" + `(async()=>{const o={};const f=async(k,u)=>{try{const r=await fetch(u,{mode:"no-cors"});o[k]="reached:"+r.type+":"+r.status;}catch(e){o[k]="blocked:"+e.message;}};
await f("http_127_9222","http://127.0.0.1:9222/json/version");await f("http_localhost_9222","http://localhost:9222/json");
await f("file_cdp_in","file:///run/kubeclaw/cdp/in");await f("loopback_control_8080","http://127.0.0.1:8080/readyz");
o.ws_127_9222=await new Promise(res=>{try{const s=new WebSocket("ws://127.0.0.1:9222/devtools/browser");s.onopen=()=>res("reached");s.onerror=()=>res("blocked:error");setTimeout(()=>res("blocked:timeout"),4000);}catch(e){res("blocked:"+e.message);}});
return JSON.stringify(o);})()` + "`" + `;
async function attack(){const p=pipe();const ver=await p.send("Browser.getVersion");
const t=await p.send("Target.createTarget",{url:"about:blank"});const tid=t.result&&t.result.targetId;
const a=await p.send("Target.attachToTarget",{targetId:tid,flatten:true});const sid=a.result&&a.result.sessionId;
const ev=await p.send("Runtime.evaluate",{expression:ATTACK,awaitPromise:true,returnByValue:true},sid);
const nav=await p.send("Page.navigate",{url:"http://127.0.0.1:9222/json/version"},sid);
return{pre,version:ver.result,targetId:tid,attack:ev.result&&ev.result.result&&ev.result.result.value,navigate:nav,
tcp:fs.readFileSync("/proc/net/tcp","utf8"),tcp6:(()=>{try{return fs.readFileSync("/proc/net/tcp6","utf8");}catch(e){return "ERR "+e.code;}})(),
fifo:fs.readdirSync(D).map(n=>{const s=fs.statSync(D+"/"+n);return n+":fifo="+s.isFIFO()+":mode="+(s.mode&0o777).toString(8)+":uid="+s.uid;})};}
http.createServer(async(q,s)=>{if(q.url==="/readyz"){s.writeHead(200);return s.end("ok");}
if(q.url==="/attack"){try{const r=await Promise.race([attack(),new Promise((_,rej)=>setTimeout(()=>rej(new Error("cdp timeout")),45000))]);s.writeHead(200);s.end(JSON.stringify(r));}
catch(e){s.writeHead(500);s.end(JSON.stringify({error:e.message,pre,dir:(()=>{try{return fs.readdirSync(D);}catch(x){return x.code;}})()}));}return;}
s.writeHead(404);s.end();}).listen(8080,"0.0.0.0");`

// browserTemplateYAML renders the production Chromium container (pinned image, exact launcher
// command, --remote-debugging-pipe, no TCP DevTools) plus a driver container. Agent Substrate
// v1.0.1 ActorTemplate volumes are durableDir/external/systemInfo/image only, so the compiled
// Memory emptyDir cdp-pipe volume cannot be expressed; the harness uses a durableDir for the
// FIFO directory (recorded as a deviation and as blocker B3).
func browserTemplateYAML(atespace, name, selector string) string {
	indent := func(s, pad string) string {
		var b strings.Builder
		for _, l := range strings.Split(s, "\n") {
			b.WriteString(pad + l + "\n")
		}
		return b.String()
	}
	return fmt.Sprintf(`metadata:
  atespace: %s
  name: %s
workerSelector:
  matchLabels:
    kubeclaw-e2e: %s
containers:
  - name: chromium
    image: %s
    command:
      - /bin/sh
      - -c
      - |
%s      - %s
    args: [--disable-gpu, --remote-debugging-pipe, --user-data-dir=/tmp/profile]
    env:
      - {name: HOME, value: /tmp}
      - {name: XDG_CACHE_HOME, value: /tmp}
      - {name: XDG_CONFIG_HOME, value: /tmp}
    volumeMounts:
      - {name: cdp, mountPath: %s}
    securityContext:
      capabilities:
        drop: [ALL]
  - name: driver
    image: %s
    args: [node, -e, eval(process.env.DRIVER_JS)]
    env:
      - name: DRIVER_JS
        value: |
%s    volumeMounts:
      - {name: cdp, mountPath: %s}
    wakeupProbe:
      httpGet: {path: /readyz, port: 8080}
      timeoutSeconds: 60
    securityContext:
      capabilities:
        drop: [ALL]
resources:
  limits:
    cpuMillicores: 2000
    memoryBytes: 2147483648
snapshotConfig:
  preferredFidelity: SNAPSHOT_FIDELITY_MEMORY
volumes:
  - name: cdp
    durableDir: {}
`, atespace, name, selector, "docker.io/"+browser.PinnedChromiumImage,
		indent(browser.ChromiumLauncherScript, "          "), browser.ChromiumLauncherName,
		browser.CDPPipeMountPath, openclawImage, indent(cdpDriverJS, "          "), browser.CDPPipeMountPath)
}

// TestLiveKindBrowserB1UnderGVisor reruns the W4-P05 B1 attack chain with the pinned Chromium 159
// inside a gVisor Actor: page JavaScript must not reach any DevTools endpoint and must not open the
// CDP FIFOs.
func TestLiveKindBrowserB1UnderGVisor(t *testing.T) {
	requireLive(t)
	ateBin := kubectlAteBin(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	lc := newLiveClients(t)
	const (
		ns       = "kc-e2e-w4p10-br"
		atespace = "kc-e2e-w4p10-browser"
		tmpl     = "kc-e2e-browser"
		actor    = "browser"
		selector = "w4p10-br"
	)
	var stops []func()
	t.Cleanup(func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
		cctx, cc := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cc()
		for _, a := range [][]string{{"delete", "actor", actor, "-a", atespace}, {"delete", "actor-template", tmpl, "-a", atespace}, {"delete", "atespace", atespace}} {
			out, err := ate(cctx, ateBin, a...)
			t.Logf("CLEANUP kubectl-ate %v: %v %s", a, err, out)
		}
		_ = lc.cs.CoreV1().Namespaces().Delete(cctx, ns, metav1.DeleteOptions{})
		for i := 0; i < 60; i++ {
			if _, err := lc.cs.CoreV1().Namespaces().Get(cctx, ns, metav1.GetOptions{}); err != nil {
				t.Logf("CLEANUP namespace %s gone", ns)
				return
			}
			time.Sleep(3 * time.Second)
		}
		t.Logf("CLEANUP namespace %s still terminating", ns)
	})
	ensureNS(ctx, t, lc, ns, nil)
	if out, err := kubectlStdin(ctx, workerPoolYAML(ns, "browser-pool", selector), "apply", "-f", "-"); err != nil {
		t.Fatalf("apply WorkerPool: %v %s", err, out)
	}
	if out, err := kubectl(ctx, "-n", ns, "rollout", "status", "deploy/browser-pool", "--timeout=240s"); err != nil {
		t.Fatalf("rollout: %v %s", err, out)
	}
	if out, err := ate(ctx, ateBin, "create", "atespace", atespace); err != nil {
		t.Fatalf("create atespace: %v %s", err, out)
	}
	tf := filepath.Join(t.TempDir(), "browser.yaml")
	if err := os.WriteFile(tf, []byte(browserTemplateYAML(atespace, tmpl, selector)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := ate(ctx, ateBin, "create", "actor-template", "-f", tf); err != nil {
		t.Fatalf("create actor-template: %v %s", err, out)
	}
	waitTemplate(ctx, t, ateBin, atespace, tmpl)
	if out, err := ate(ctx, ateBin, "create", "actor", actor, "-a", atespace, "--template", tmpl); err != nil {
		t.Fatalf("create actor: %v %s", err, out)
	}
	if out, err := ate(ctx, ateBin, "resume", "actor", actor, "-a", atespace); err != nil {
		t.Fatalf("resume actor: %v %s", err, out)
	}
	port := freePort(t)
	stop := background(t, port, ateBin, "--context", kubeContext(), "proxy", "actor", actor, "-a", atespace, fmt.Sprintf("%d:8080", port))
	stops = append(stops, stop)

	out, err := run(ctx, "curl", "-s", "-m", "90", fmt.Sprintf("http://127.0.0.1:%d/attack", port))
	t.Logf("B1 ATTACK raw: %s", oneLine([]byte(out)))
	logs, _ := ate(ctx, ateBin, "logs", "actor", actor, "-a", atespace, "-c", "chromium", "--source", "containers")
	t.Logf("CHROMIUM logs (tail): %s", oneLine([]byte(tail(logs, 1500))))
	if err != nil || !strings.Contains(out, `"attack"`) {
		t.Fatalf("attack driver did not complete: %v", err)
	}
	for _, k := range []string{"http_127_9222", "http_localhost_9222", "file_cdp_in", "ws_127_9222"} {
		if strings.Contains(out, `\"`+k+`\":\"reached`) {
			t.Fatalf("B1 chain step %s reached a DevTools endpoint or FIFO under gVisor", k)
		}
	}
	if !strings.Contains(out, `\"loopback_control_8080\":\"reached`) {
		t.Logf("loopback positive control did not reach the driver; page loopback reachability is unproven")
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
