import { strict as assert } from "node:assert";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { test } from "node:test";

import { MAX_ANSWER, ProtocolError, call, encodeFrame } from "../src/protocol";

type Handler = (socket: net.Socket, request: Record<string, unknown>) => void;

function frame(body: Buffer): Buffer {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

function reply(socket: net.Socket, value: unknown): void {
  socket.write(frame(Buffer.from(JSON.stringify(value))));
}

/** A fake daemon: one request per connection, answered by `handler`. */
async function fake(handler: Handler): Promise<{ file: string; close: () => Promise<void>; seen: Buffer[] }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cx-ext-"));
  const file = path.join(dir, "api.sock");
  const seen: Buffer[] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk as Buffer]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        seen.push(buf);
        handler(socket, JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0)).toString()) as Record<string, unknown>);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(file, resolve));
  return {
    file,
    seen,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          fs.rmSync(dir, { recursive: true, force: true });
          resolve();
        });
        for (const socket of sockets) socket.destroy();
      }),
  };
}

async function rejects(promise: Promise<unknown>, kind: string): Promise<ProtocolError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof ProtocolError, String(error));
    assert.equal(error.kind, kind, error.message);
    return error;
  }
  throw new Error(`expected ${kind}`);
}

test("a request is a length-prefixed JSON object and the answer is read back", async () => {
  const daemon = await fake((socket, request) => reply(socket, { id: request["id"], ok: true, result: { unlocked: false } }));
  const result = await call(daemon.file, "status", {}, { timeoutMs: 1000 });
  assert.deepEqual(result, { unlocked: false });
  const sent = daemon.seen[0]!;
  assert.equal(sent.readUInt32BE(0), sent.length - 4);
  const body = JSON.parse(sent.subarray(4).toString()) as Record<string, unknown>;
  assert.equal(body["method"], "status");
  assert.ok(Number.isInteger(body["id"]) && (body["id"] as number) > 0);
  await daemon.close();
});

test("agent_feed carries the agent name and nothing else", async () => {
  const daemon = await fake((socket, request) => reply(socket, { id: request["id"], ok: true, result: { count: 0 } }));
  await call(daemon.file, "agent_feed", { agent: "mine" }, { timeoutMs: 1000 });
  const body = JSON.parse(daemon.seen[0]!.subarray(4).toString()) as Record<string, unknown>;
  assert.deepEqual(Object.keys(body).sort(), ["agent", "id", "method"]);
  await daemon.close();
});

test("only the read methods and rotate can be asked; an answer to a prompt cannot be represented", async () => {
  for (const method of ["approve", "review", "agent_add", "unlock", "lock", "put", "get", "mount", "unmount", "verify", "revoke", "nope"]) {
    await rejects(call("/nonexistent", method as never, {}, { timeoutMs: 100 }), "refused-locally");
  }
});

test("an incident can be listed and viewed, but closing one is not a method the extension sends", async () => {
  await rejects(call("/nonexistent", "incident_close" as never, { incident: "4" } as never, { timeoutMs: 100 }), "refused-locally");
  await rejects(call("/nonexistent", "incident_show", {}, { timeoutMs: 100 }), "refused-locally");
  for (const incident of ["", "x", "0", "1 2", "1\n", "-4", "9".repeat(19)]) {
    await rejects(call("/nonexistent", "incident_show", { incident }, { timeoutMs: 100 }), "refused-locally");
  }
  await rejects(call("/nonexistent", "incident_list", { incident: "4" }, { timeoutMs: 100 }), "refused-locally");
  await rejects(call("/nonexistent", "incident_show", { incident: "4", agent: "x" } as never, { timeoutMs: 100 }), "refused-locally");
  await rejects(call("/nonexistent/api.sock", "incident_show", { incident: "4" }, { timeoutMs: 500 }), "not-running");
});

test("an extra field for a method is refused before anything is sent", async () => {
  await rejects(call("/nonexistent", "status", { answer: "once" } as never, { timeoutMs: 100 }), "refused-locally");
  await rejects(call("/nonexistent", "agent_feed", { agent: "x\ny" }, { timeoutMs: 100 }), "refused-locally");
});

test("a daemon that is not there is reported as not running", async () => {
  await rejects(call("/nonexistent/api.sock", "status", {}, { timeoutMs: 500 }), "not-running");
});

test("a path too long for a socket is refused", async () => {
  await rejects(call("/" + "a".repeat(120), "status", {}, { timeoutMs: 100 }), "refused-locally");
});

test("an answer larger than the cap is dropped on its length, before the body is read", async () => {
  const daemon = await fake((socket) => {
    const head = Buffer.alloc(4);
    head.writeUInt32BE(MAX_ANSWER + 1);
    socket.write(head);
  });
  await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "too-large");
  await daemon.close();
});

test("an answer of exactly the cap is read", async () => {
  const daemon = await fake((socket, request) => {
    const pad = "a".repeat(MAX_ANSWER - Buffer.byteLength(JSON.stringify({ id: request["id"], ok: true, result: { s: "" } })));
    reply(socket, { id: request["id"], ok: true, result: { s: pad } });
  });
  const result = (await call(daemon.file, "status", {}, { timeoutMs: 1000 })) as { s: string };
  assert.equal(result.s.length > 60000, true);
  await daemon.close();
});

test("a daemon that never answers ends at the deadline", async () => {
  const daemon = await fake(() => undefined);
  const started = Date.now();
  await rejects(call(daemon.file, "status", {}, { timeoutMs: 150 }), "timeout");
  assert.ok(Date.now() - started < 1000);
  await daemon.close();
});

test("a daemon that trickles bytes still ends at the overall deadline", async () => {
  const daemon = await fake((socket) => {
    socket.write(Buffer.from([0, 0, 3, 232])); // 1000 bytes follow, one at a time
    const timer = setInterval(() => socket.write(Buffer.from("a")), 20);
    socket.on("close", () => clearInterval(timer));
    socket.on("error", () => clearInterval(timer));
  });
  const started = Date.now();
  try {
    await rejects(call(daemon.file, "status", {}, { timeoutMs: 200 }), "timeout");
    assert.ok(Date.now() - started < 1000);
  } finally {
    await daemon.close();
  }
});

test("an answer for another request is refused", async () => {
  const daemon = await fake((socket, request) => reply(socket, { id: (request["id"] as number) + 1, ok: true, result: {} }));
  await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "bad-reply");
  await daemon.close();
});

test("a connection closed with no answer, a cut answer and non-JSON are bad replies", async () => {
  let n = 0;
  const daemon = await fake((socket) => {
    n += 1;
    if (n === 1) socket.end();
    else if (n === 2) socket.end(frame(Buffer.from('{"id":')).subarray(0, 6));
    else socket.end(frame(Buffer.from("not json")));
  });
  for (let i = 0; i < 3; i += 1) await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "bad-reply");
  await daemon.close();
});

test("a reply that is not an object with ok is a bad reply", async () => {
  let n = 0;
  const daemon = await fake((socket, request) => {
    n += 1;
    reply(socket, n === 1 ? [1] : n === 2 ? { id: request["id"] } : { id: request["id"], ok: "yes" });
  });
  for (let i = 0; i < 3; i += 1) await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "bad-reply");
  await daemon.close();
});

test("a refusal carries the daemon's code and message, also with id 0 at accept", async () => {
  let n = 0;
  const daemon = await fake((socket, request) => {
    n += 1;
    reply(socket, { id: n === 1 ? request["id"] : 0, ok: false, error: { code: "locked", message: "the vault is locked" } });
  });
  for (let i = 0; i < 2; i += 1) {
    const error = await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "daemon-error");
    assert.equal(error.code, "locked");
    assert.equal(error.message, "the vault is locked");
  }
  await daemon.close();
});

test("an error text from the daemon is bounded and stripped of control characters", async () => {
  const daemon = await fake((socket, request) =>
    reply(socket, { id: request["id"], ok: false, error: { code: "x\u001b[2J", message: "a\u0000b\nc" + "z".repeat(5000) } }),
  );
  const error = await rejects(call(daemon.file, "status", {}, { timeoutMs: 1000 }), "daemon-error");
  assert.ok(!/[\u0000-\u001f\u007f]/.test(error.message + error.code));
  assert.ok(error.message.length <= 300);
  await daemon.close();
});

test("encodeFrame writes a 4-byte big-endian length", () => {
  const out = encodeFrame({ id: 1, method: "status" });
  assert.equal(out.readUInt32BE(0), out.length - 4);
});
