// interaction-logger.js — capture the analyst<->AI interaction stream.

// Purpose: log every message, tool call, and permission decision WITHOUT
// standing up an LLM gateway. This plugin is an in-process observer: it sees
// the full stream but does not sit in the request path.

// Output: plain append-only JSONL on the local filesystem. Tamper-evidence is
// explicitly NOT a concern — no hash-chaining, no off-box shipping. The log
// is a plain local file.
//
// This is a SKELETON. The hook signatures are sketched; the write mechanism
// and the exact event payload shapes must be verified against the OpenCode
// plugin API before this is production-ready.

const LOG_PATH = process.env.BLUE_BENCH_LOG_PATH || "~/Desktop/blue-bench-interactions.jsonl";

function append(entry) {
  // TODO: implement append-only write (fs.appendFileSync with the path
  // expanded). No integrity mechanism by design.
}

export const InteractionLogger = async ({ client, directory }) => {
  await client.app.log({
    body: { service: "interaction-logger", level: "info", message: "initialized" },
  });

  return {
    // Lifecycle
    "session.created": async (input) => {
      append({ type: "session.created", ts: Date.now(), sessionId: input?.session?.id });
    },
    "session.idle": async (input) => {
      append({ type: "session.idle", ts: Date.now(), sessionId: input?.session?.id });
    },
    "session.compacted": async (input) => {
      append({ type: "session.compacted", ts: Date.now(), sessionId: input?.session?.id });
    },
    "session.error": async (input) => {
      append({ type: "session.error", ts: Date.now(), sessionId: input?.session?.id });
    },

    // Content
    "message.updated": async (input) => {
      // TODO: verify whether this emits full content or streamed deltas.
      // If deltas, reconstruct per message id before appending.
      append({ type: "message.updated", ts: Date.now(), message: input?.message });
    },

    // Tool calls — the "what did the AI actually do" audit trail
    "tool.execute.after": async (input, output) => {
      append({
        type: "tool.execute",
        ts: Date.now(),
        tool: input?.tool,
        args: input?.args,
        result: output?.result,
      });
    },

    // Human-in-the-loop decisions
    "permission.replied": async (input) => {
      append({ type: "permission.replied", ts: Date.now(), decision: input?.decision });
    },
  };
};
