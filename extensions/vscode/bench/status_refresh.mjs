// The status view refreshes in under 50 ms against a fake daemon: one status call, one prompts call
// and the per-agent feeds of eight agents, the most one refresh makes. Run: `npm run bench`.
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { call } = require("../out/src/protocol.js");
const { statusModel, promptsModel, feedModel, blockedModel } = require("../out/src/models.js");

const answers = {
  status: { unlocked: true, mode: "full", mode_why: "", keys_level: "secret", buffers_level: "locked", minimum_level: "secret", core_dumps: "off", bpf_lsm: true, served_by: "crypthixd", connections: 2, vault: "v1", root: 12, epoch: 3, entries: 400 },
  prompts: { count: 3, shown: 3, notice: "", lines: "1: /usr/bin/x wants to read /a (program x ab, pid 5, tree a < b, 4 s ago)\n2: y\n3: z\n" },
  agent_feed: { count: 40, shown: 40, lines: Array.from({ length: 40 }, (_, i) => `${1700000000 + i} read ${i % 2 ? "denied" : "allowed"} src/file${i}.rs`).join("\n") + "\n" },
};
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cx-bench-"));
const file = path.join(dir, "api.sock");
const server = net.createServer((socket) => {
  socket.on("data", (buf) => {
    const request = JSON.parse(buf.subarray(4).toString());
    const result = request.method === "agent_feed" && !request.agent ? { count: 8, shown: 8, lines: Array.from({ length: 8 }, (_, i) => `agent${i}`).join("\n") + "\n" } : answers[request.method];
    const body = Buffer.from(JSON.stringify({ id: request.id, ok: true, result }));
    const head = Buffer.alloc(4);
    head.writeUInt32BE(body.length);
    socket.end(Buffer.concat([head, body]));
  });
});
await new Promise((resolve) => server.listen(file, resolve));

async function refresh() {
  statusModel(await call(file, "status"));
  promptsModel(await call(file, "prompts"));
  const names = feedModel(await call(file, "agent_feed"), true).names;
  const feeds = [];
  for (const agent of names) feeds.push({ agent, answer: await call(file, "agent_feed", { agent }) });
  blockedModel(feeds);
}

for (let i = 0; i < 5; i += 1) await refresh(); // warm up
const times = [];
for (let i = 0; i < 50; i += 1) {
  const start = performance.now();
  await refresh();
  times.push(performance.now() - start);
}
times.sort((a, b) => a - b);
const median = times[Math.floor(times.length / 2)];
const worst = times[times.length - 1];
console.log(`status refresh: median ${median.toFixed(1)} ms, worst ${worst.toFixed(1)} ms over ${times.length} runs`);
server.close();
fs.rmSync(dir, { recursive: true, force: true });
if (median >= 50) {
  console.error("over the 50 ms goal");
  process.exit(1);
}
