/**
 * The client of the daemon's local API: JSON on the user socket, each message behind a 4-byte
 * big-endian length. It can only ask what the extension needs. The methods that answer a prompt,
 * change the policy or take the passphrase are not here, so the extension cannot send them (M-26).
 */
import * as net from "node:net";

import { sanitize } from "./text";

/** The largest answer the daemon sends (its own cap); a longer length is dropped unread. */
export const MAX_ANSWER = 64 * 1024;
/** A socket path must fit `sockaddr_un`. */
const MAX_SOCKET_PATH = 107;
const AGENT = /^[a-z0-9_][a-z0-9_-]{0,63}$/;

/** The only methods the extension sends. */
export type Method = "status" | "log" | "prompts" | "agent_feed" | "mount_status" | "rules" | "rotate" | "incident_list" | "incident_show";
const METHODS: readonly string[] = ["status", "log", "prompts", "agent_feed", "mount_status", "rules", "rotate", "incident_list", "incident_show"];
/** An incident number: digits from 1, short enough to be exact as a JSON number. Closing one is not a method here (it needs presence). */
const INCIDENT = /^[1-9][0-9]{0,14}$/;

export interface Params {
  agent?: string;
  incident?: string;
}
export type Answer = Record<string, unknown>;

export type ErrorKind = "refused-locally" | "not-running" | "io" | "timeout" | "too-large" | "bad-reply" | "daemon-error";

export class ProtocolError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
    readonly code = "",
  ) {
    super(sanitize(message));
    this.name = "ProtocolError";
  }
}

export function encodeFrame(request: object): Buffer {
  const body = Buffer.from(JSON.stringify(request));
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

let nextId = 1;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Asks the daemon one question and returns its `result`. One connection per call; the whole
 * exchange, not only the idle time, ends at `timeoutMs`.
 */
export function call(socketPath: string, method: Method, params: Params = {}, options: { timeoutMs?: number } = {}): Promise<Answer> {
  const timeoutMs = options.timeoutMs ?? 3000;
  if (!METHODS.includes(method)) return Promise.reject(new ProtocolError("refused-locally", "a method the extension does not send"));
  const extra = Object.keys(params).filter((key) => !(method === "agent_feed" && key === "agent") && !(method === "incident_show" && key === "incident"));
  if (extra.length > 0) return Promise.reject(new ProtocolError("refused-locally", "a field this method does not take"));
  if (params.agent !== undefined && !AGENT.test(params.agent)) {
    return Promise.reject(new ProtocolError("refused-locally", "not an agent name"));
  }
  if (method === "incident_show" && (params.incident === undefined || !INCIDENT.test(params.incident))) {
    return Promise.reject(new ProtocolError("refused-locally", "not an incident number"));
  }
  if (Buffer.byteLength(socketPath) > MAX_SOCKET_PATH || socketPath.includes("\0")) {
    return Promise.reject(new ProtocolError("refused-locally", "the socket path is too long"));
  }
  const id = nextId++;
  const request: Record<string, unknown> = { id, method };
  if (params.agent !== undefined) request["agent"] = params.agent;
  if (params.incident !== undefined) request["incident"] = Number(params.incident);

  return new Promise<Answer>((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let chunks: Buffer[] = [];
    let have = 0;
    let done = false;
    const finish = (error: ProtocolError | undefined, result?: Answer): void => {
      if (done) return;
      done = true;
      clearTimeout(deadline);
      socket.destroy();
      if (error) reject(error);
      else resolve(result as Answer);
    };
    const deadline = setTimeout(() => finish(new ProtocolError("timeout", "the daemon did not answer in time")), timeoutMs);

    socket.on("connect", () => socket.write(encodeFrame(request)));
    socket.on("error", (error: NodeJS.ErrnoException) => {
      const gone = error.code === "ENOENT" || error.code === "ECONNREFUSED" || error.code === "ENOTSOCK";
      finish(new ProtocolError(gone ? "not-running" : "io", gone ? "the daemon is not running" : `socket error ${error.code ?? ""}`));
    });
    socket.on("close", () => finish(new ProtocolError("bad-reply", "the daemon closed the connection without a full answer")));
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      have += chunk.length;
      if (have < 4) return;
      const all = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
      chunks = [all];
      const length = all.readUInt32BE(0);
      // The size is checked before any of the body is kept or parsed.
      if (length > MAX_ANSWER) return finish(new ProtocolError("too-large", "the daemon's answer is larger than allowed"));
      if (length === 0) return finish(new ProtocolError("bad-reply", "an empty answer"));
      if (have < 4 + length) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(all.subarray(4, 4 + length).toString("utf8"));
      } catch {
        return finish(new ProtocolError("bad-reply", "the answer is not JSON"));
      }
      if (!isObject(parsed) || typeof parsed["ok"] !== "boolean" || typeof parsed["id"] !== "number") {
        return finish(new ProtocolError("bad-reply", "the answer has the wrong shape"));
      }
      if (parsed["ok"] === false) {
        // id 0 is a refusal at accept, before the daemon read a request.
        if (parsed["id"] !== id && parsed["id"] !== 0) return finish(new ProtocolError("bad-reply", "the answer is for another request"));
        const error = isObject(parsed["error"]) ? parsed["error"] : {};
        return finish(new ProtocolError("daemon-error", sanitize(error["message"] ?? "refused"), sanitize(error["code"] ?? "", 40)));
      }
      if (parsed["id"] !== id) return finish(new ProtocolError("bad-reply", "the answer is for another request"));
      finish(undefined, isObject(parsed["result"]) ? parsed["result"] : {});
    });
  });
}
