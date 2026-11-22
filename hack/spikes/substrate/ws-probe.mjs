// Minimal WebSocket probe for OpenClaw Gateway wire protocol over kubectl ate proxy.
// Usage: node ws-probe.mjs [ws://127.0.0.1:18789] [token]

const url = process.argv[2] || "ws://127.0.0.1:18789";
const token = process.argv[3] || process.env.OPENCLAW_GATEWAY_TOKEN || "spike-ephemeral-gateway-token";

const ws = new WebSocket(url, {
  headers: { Origin: "http://127.0.0.1:18789" },
});

const timeout = setTimeout(() => {
  console.error("TIMEOUT waiting for OpenClaw WS handshake/health");
  process.exit(1);
}, 15000);

let connectReqId = "req-connect-1";
let healthReqId = "req-health-2";
let stage = "await-challenge";

ws.addEventListener("open", () => {
  // OpenClaw sends connect.challenge first, or accepts connect immediately.
  setTimeout(() => {
    if (stage === "await-challenge") {
      sendConnect();
    }
  }, 400);
});

function sendConnect() {
  stage = "await-hello";
  ws.send(JSON.stringify({
    type: "req",
    id: connectReqId,
    method: "connect",
    params: {
      minProtocol: 4,
      maxProtocol: 4,
      client: {
        id: "gateway-client",
        version: "0.0.0-spike",
        platform: "node",
        mode: "backend",
      },
      role: "operator",
      scopes: ["operator.read", "operator.write"],
      auth: { token },
    },
  }));
}

ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(String(ev.data));
  if (msg.type === "event" && msg.event === "connect.challenge") {
    console.log("EVENT connect.challenge nonce=" + (msg.payload?.nonce || "<none>"));
    if (stage === "await-challenge") {
      sendConnect();
    }
    return;
  }
  if (msg.type === "res" && msg.id === connectReqId) {
    if (!msg.ok) {
      console.error("CONNECT_ERR:", JSON.stringify(msg.error));
      clearTimeout(timeout);
      ws.close();
      process.exit(2);
    }
    console.log("CONNECT_OK protocol=" + msg.payload?.protocol + " server=" + JSON.stringify(msg.payload?.server));
    stage = "await-health";
    ws.send(JSON.stringify({
      type: "req",
      id: healthReqId,
      method: "health",
      params: {},
    }));
    return;
  }
  if (msg.type === "res" && msg.id === healthReqId) {
    console.log("HEALTH_OK ok=" + msg.ok + " payload=" + JSON.stringify(msg.payload));
    clearTimeout(timeout);
    ws.close();
    process.exit(msg.ok ? 0 : 3);
  }
});

ws.addEventListener("error", (err) => {
  console.error("WS_ERROR:", err.message || err);
  clearTimeout(timeout);
  process.exit(1);
});
