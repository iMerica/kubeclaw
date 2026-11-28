package local

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// sbxRun runs the host sbx CLI with argv only (test-side probes; never a shell on the host).
func sbxRun(ctx context.Context, stdin []byte, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "sbx", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

// inSandbox runs argv inside the sandbox via `sbx exec --no-input` (stdin forwarded with -i).
func inSandbox(ctx context.Context, sb string, stdin []byte, argv ...string) (string, string, error) {
	args := []string{"exec", "--no-input"}
	if stdin != nil {
		args = append(args, "-i")
	}
	args = append(append(args, sb), argv...)
	return sbxRun(ctx, stdin, args...)
}

// marker is a host-loopback HTTP server whose body proves a request reached the host.
type marker struct {
	Port  int
	Token string
	srv   *http.Server
	hits  chan string
}

func startMarker(t *testing.T, addr string) *marker {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil
	}
	m := &marker{Port: ln.Addr().(*net.TCPAddr).Port, Token: fmt.Sprintf("KC-HOST-MARKER-%d", time.Now().UnixNano()), hits: make(chan string, 64)}
	m.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case m.hits <- r.Host + " " + r.URL.String():
		default:
		}
		_, _ = w.Write([]byte(m.Token))
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() { _ = m.srv.Close() })
	return m
}

func (m *marker) drain() []string {
	var out []string
	for {
		select {
		case h := <-m.hits:
			out = append(out, h)
		default:
			return out
		}
	}
}

type livePolicyRule struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Scope        string          `json:"scope"`
	SandboxID    string          `json:"sandbox_id"`
	ResourceType string          `json:"resource_type"`
	Decision     string          `json:"decision"`
	Resources    json.RawMessage `json:"resources"`
	Status       string          `json:"status"`
	Editable     *bool           `json:"editable"`
}

func (r livePolicyRule) resourceList() ([]string, error) {
	var list []string
	if err := json.Unmarshal(r.Resources, &list); err == nil {
		return list, nil
	}
	var one string
	if err := json.Unmarshal(r.Resources, &one); err != nil {
		return nil, fmt.Errorf("rule %q: unparseable resources", r.ID)
	}
	return []string{one}, nil
}

// customSecrets lists sandbox-scoped custom secrets (env -> placeholder) from the host.
func customSecrets(ctx context.Context, sb string) (map[string]string, error) {
	out, _, err := sbxRun(ctx, nil, "secret", "ls", "--no-input", "--sandbox", sb, "--json")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Custom []struct {
			Env         string `json:"env"`
			Placeholder string `json:"placeholder"`
			Scope       string `json:"scope"`
		} `json:"custom_secrets"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, c := range doc.Custom {
		if c.Scope == sb {
			m[c.Env] = c.Placeholder
		}
	}
	return m, nil
}

// sandboxRules returns sandbox-scoped network rule resources from the live listing.
func sandboxRules(ctx context.Context, sb string) ([]string, error) {
	out, _, err := sbxRun(ctx, nil, "policy", "ls", "--no-input", "--json", sb)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Rules []livePolicyRule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err
	}
	var res []string
	for _, r := range doc.Rules {
		if r.Scope == "sandbox:"+sb && strings.HasPrefix(r.ResourceType, "network") {
			l, _ := r.resourceList()
			res = append(res, r.Decision+" "+strings.Join(l, ","))
		}
	}
	return res, nil
}

func redactPH(s string, phs ...string) string {
	for _, p := range phs {
		if p != "" {
			s = strings.ReplaceAll(s, p, "<placeholder>")
		}
	}
	return s
}

// wsClientPy is a minimal WebSocket client run inside the sandbox with python3 (stdin). It
// speaks absolute-form HTTP to the sbx proxy from $HTTP_PROXY, so the proxy sees (and may
// substitute) the Authorization header on the upgrade request. argv: host port path bearer
// msgs-json. Each msg may use $TARGET / $SESSION from earlier responses. Prints JSON lines.
const wsClientPy = `
import os,sys,socket,base64,json,struct,urllib.parse
p=urllib.parse.urlparse(os.environ["HTTP_PROXY"])
host,port,path,auth=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]
msgs=json.loads(sys.argv[5]) if len(sys.argv)>5 else []
s=socket.create_connection((p.hostname,p.port),timeout=40)
key=base64.b64encode(os.urandom(16)).decode()
req="GET http://%s:%d%s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"%(host,port,path,host,port,key)+("" if auth=="-" else "Authorization: Bearer %s\r\n"%auth)+"\r\n"
s.sendall(req.encode())
buf=b""
while b"\r\n\r\n" not in buf:
    d=s.recv(65536)
    if not d: break
    buf+=d
head,_,buf=buf.partition(b"\r\n\r\n")
status=head.split(b"\r\n")[0].decode(errors="replace")
print(json.dumps({"status":status}),flush=True)
if " 101 " not in status:
    print(json.dumps({"body":buf.decode(errors="replace")[:400]}),flush=True); sys.exit(0)
def send(t):
    b=t.encode(); m=os.urandom(4); h=bytes([0x81])
    n=len(b)
    if n<126: h+=bytes([0x80|n])
    elif n<65536: h+=bytes([0x80|126])+struct.pack(">H",n)
    else: h+=bytes([0x80|127])+struct.pack(">Q",n)
    s.sendall(h+m+bytes(x^m[i%4] for i,x in enumerate(b)))
def need(n):
    global buf
    while len(buf)<n:
        d=s.recv(65536)
        if not d: raise EOFError()
        buf+=d
    r=buf[:n]; buf=buf[n:]; return r
def recv():
    h=need(2); op=h[0]&15; n=h[1]&127
    if n==126: n=struct.unpack(">H",need(2))[0]
    elif n==127: n=struct.unpack(">Q",need(8))[0]
    d=need(n)
    if op==8: raise EOFError("close")
    return d.decode(errors="replace")
v={}
import time
for i,m in enumerate(msgs):
    if "sleep" in m:
        time.sleep(m["sleep"]); continue
    t=json.dumps(m)
    for k,x in v.items(): t=t.replace("$"+k,x)
    send(t); want=json.loads(t).get("id")
    try:
        while True:
            r=json.loads(recv())
            if r.get("id")==want: break
    except Exception as e:
        print(json.dumps({"id":want,"closed":str(e)}),flush=True); break
    res=r.get("result") or {}
    if "targetId" in res: v["TARGET"]=res["targetId"]
    if "sessionId" in res: v["SESSION"]=res["sessionId"]
    print(json.dumps(r)[:1500],flush=True)
`
