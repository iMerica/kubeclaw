package production

import (
	"fmt"
	"strings"
)

// probeJS is the in-Actor probe server (Node.js, port 8080). It only performs the probe the
// gate asks for and returns the raw outcome; it holds no secret.
const probeJS = `const http=require("http"),https=require("https"),net=require("net"),dns=require("dns"),fs=require("fs"),path=require("path"),os=require("os");
const CA="/run/ate/egress-trust-bundle/trust-bundle.pem";
const pHttp=p=>new Promise(r=>{const u=new URL(p.url),sec=u.protocol==="https:",port=u.port?+u.port:(sec?443:80);
const o={hostname:u.hostname,port,path:u.pathname+u.search,method:p.method||"GET",headers:p.headers||{},timeout:p.timeoutMs||8000};
if(sec){o.servername=u.hostname;o.rejectUnauthorized=true;try{o.ca=fs.readFileSync(CA);}catch{}}
const q=(sec?https:http).request(o,res=>{const c=[];res.on("data",d=>c.push(d));res.on("end",()=>r({ok:res.statusCode>=200&&res.statusCode<400,status:res.statusCode,body:Buffer.concat(c).toString("utf8").slice(0,3000)}));});
q.on("timeout",()=>q.destroy(new Error("ETIMEDOUT")));q.on("error",e=>r({ok:false,error:e.message,code:e.code||null}));q.end();});
const pTcp=p=>new Promise(r=>{let d=0,conn=false,ch=[];const fin=o=>{if(!d){d=1;try{s.destroy();}catch{}r(o);}};
const s=net.createConnection({host:p.host,port:+p.port});const t=setTimeout(()=>fin({ok:conn&&ch.length>0,connected:conn,data:Buffer.concat(ch).toString("latin1").slice(0,300),timeout:true}),p.timeoutMs||4000);
s.on("connect",()=>{conn=true;if(p.payload)s.write(p.payload);});s.on("data",c=>{ch.push(c);});
s.on("end",()=>{clearTimeout(t);fin({ok:ch.length>0,connected:conn,eof:true,data:Buffer.concat(ch).toString("latin1").slice(0,300)});});
s.on("error",e=>{clearTimeout(t);fin({ok:false,connected:conn,error:e.message,code:e.code||null});});});
const pDns=p=>new Promise(r=>dns.lookup(p.hostname,{all:true},(e,a)=>e?r({ok:false,code:e.code}):r({ok:true,addresses:a})));
const scan=n=>{const f=[];for(const[k,v]of Object.entries(process.env))if(String(v).includes(n)||k.includes(n))f.push("env:"+k);
const walk=(d,dp)=>{if(dp>4)return;try{for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p,dp+1);else if(e.isFile()){try{if(fs.statSync(p).size<1048576&&fs.readFileSync(p,"latin1").includes(n))f.push("file:"+p);}catch{}}}}catch{}};
["/tmp","/run","/home","/etc","/data","/var"].forEach(d=>walk(d,0));return{ok:f.length===0,foundIn:f};};
const rd=f=>{try{return fs.readFileSync(f,"utf8");}catch(e){return "ERR "+e.code;}};
const sys=()=>({release:os.release(),version:rd("/proc/version").trim(),uid:process.getuid(),tcp:rd("/proc/net/tcp"),tcp6:rd("/proc/net/tcp6"),resolv:rd("/etc/resolv.conf"),envKeys:Object.keys(process.env).sort()});
const wr=p=>{try{fs.mkdirSync(path.dirname(p.file),{recursive:true});fs.writeFileSync(p.file,p.data);const st=fs.statSync(p.file);return{ok:true,uid:st.uid};}catch(e){return{ok:false,error:e.message};}};
const re=p=>{try{const st=fs.statSync(p.file);return{ok:true,data:fs.readFileSync(p.file,"utf8"),uid:st.uid};}catch(e){return{ok:false,error:e.code};}};
http.createServer((q,s)=>{if(q.url==="/readyz"){s.writeHead(200);return s.end("ok");}
if(q.url==="/probe"&&q.method==="POST"){let b="";q.on("data",c=>b+=c);q.on("end",async()=>{try{const p=JSON.parse(b||"{}");
const m={http:pHttp,raw_tcp:pTcp,dns:pDns,scan:x=>scan(x.needle),sys:sys,write:wr,read:re}[p.action];const out=m?await m(p):{error:"unknown action"};
s.writeHead(200,{"content-type":"application/json"});s.end(JSON.stringify(out));}catch(e){s.writeHead(500);s.end(JSON.stringify({error:e.message}));}});return;}
s.writeHead(404);s.end();}).listen(8080,"0.0.0.0");`

// workerPoolYAML renders the gate WorkerPool (namespace, name and selector label from the
// substrate-compiled WorkerPool naming).
func workerPoolYAML(ns, name, selector string) string {
	return fmt.Sprintf(`apiVersion: ate.dev/v1
kind: WorkerPool
metadata:
  name: %s
  namespace: %s
  labels:
    kubeclaw-e2e: %s
spec:
  replicas: 1
  workerImage: %s
  sandboxClasses:
    - name: gvisor
  template:
    resources:
      limits: {cpu: "2", memory: 3Gi}
      requests: {cpu: 250m, memory: 1Gi}
`, name, ns, selector, workerImage)
}

// probeTemplateYAML renders the probe ActorTemplate (protojson). It mounts the egress trust bundle
// and a durableDir at /data for the persistence checks.
func probeTemplateYAML(atespace, name, selector, fidelity string) string {
	var js strings.Builder
	for _, l := range strings.Split(probeJS, "\n") {
		js.WriteString("          " + l + "\n")
	}
	return fmt.Sprintf(`metadata:
  atespace: %s
  name: %s
workerSelector:
  matchLabels:
    kubeclaw-e2e: %s
containers:
  - name: probe
    image: %s
    args: [node, -e, eval(process.env.PROBE_JS)]
    env:
      - name: PROBE_JS
        value: |
%s    volumeMounts:
      - name: system-info
        mountPath: /run/ate/egress-trust-bundle
      - name: data
        mountPath: /data
    wakeupProbe:
      httpGet: {path: /readyz, port: 8080}
      timeoutSeconds: 60
    securityContext:
      capabilities:
        drop: [ALL]
resources:
  limits:
    cpuMillicores: 1000
    memoryBytes: 1073741824
snapshotConfig:
  preferredFidelity: %s
volumes:
  - name: system-info
    systemInfo:
      dataSources:
        - trustBundle:
            names: [egress-mitm.ate.dev, system-roots.ate.dev]
            path: trust-bundle.pem
  - name: data
    durableDir: {}
`, atespace, name, selector, openclawImage, js.String(), fidelity)
}
