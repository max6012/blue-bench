// lessons.js — cross-session memory (the analyst-influence layer).

// Purpose: let a team's lessons learned on one day carry into the next. A
// note is session-scoped; a *promoted* note becomes a durable lesson loaded
// into future sessions' context.

// Design (from the Blue-Bench player-influence layer memo):
//   - hybrid curation: agent PROPOSES candidate lessons, a human APPROVES.
//   - per-track store (bt1, bt2, ...), append-only JSONL + index.
//   - proposals queue; they do not interrupt incident work.
//
// This is a SKELETON. The tool() signatures and hook payloads are sketched;
// the store schema, token-budget injection, and proposal heuristic are TODO.

import { tool } from "@opencode-ai/plugin";

const STORE_DIR = process.env.BLUE_BENCH_LESSONS_DIR || "/var/lib/blue-bench/lessons";

// TODO: implement the store. Schema (from the memo):
//   lessons_<track>.jsonl  — append-only, one lesson per line
//   index                  — active/demoted/superseded state
//   promotion log          — full context at promotion time, proposer + approver

function trackId(ctx) {
  // TODO: resolve the track (bt1, bt2, ...) from session/env/config.
  return process.env.BLUE_BENCH_TRACK || "default";
}

function loadApprovedLessons(track) {
  // TODO: read approved lessons for `track`, return a short curated block.
  return [];
}

export const LessonsPlugin = async (ctx) => {
  return {
    // Inject approved lessons at session start.
    "session.created": async (input) => {
      const lessons = loadApprovedLessons(trackId(ctx));
      // TODO: inject `lessons` into the session context under a token budget.
      // Compose with compaction so lessons survive context eviction.
    },

    // Re-inject lessons after compaction so they are not lost.
    "session.compacted": async (input) => {
      const lessons = loadApprovedLessons(trackId(ctx));
      // TODO: re-inject `lessons` into the compacted context.
    },

    // The propose/approve tool surface.
    tool: {
      lessons_propose: tool({
        description: "Propose a candidate lesson for the team's cross-session store. Lands in a review queue; does not modify the active store.",
        args: {
          summary: tool.schema.string().describe("One-line summary of the lesson"),
          source_note_key: tool.schema.string().optional().describe("Source note key, if any"),
          evidence_refs: tool.schema.array(tool.schema.string()).optional().describe("Evidence references"),
          tags: tool.schema.array(tool.schema.string()).optional().describe("Tags"),
        },
        async execute(args, context) {
          // TODO: append to the proposal queue with proposed_by = "agent".
          return "proposal queued";
        },
      }),

      lessons_approve: tool({
        description: "Approve a queued lesson proposal (human gate).",
        args: {
          proposal_id: tool.schema.string().describe("Proposal id"),
          edits: tool.schema.string().optional().describe("Optional edits to the summary"),
        },
        async execute(args, context) {
          // TODO: promote the proposal to the active store, record approver.
          return "approved";
        },
      }),

      lessons_dismiss: tool({
        description: "Dismiss a queued lesson proposal.",
        args: {
          proposal_id: tool.schema.string().describe("Proposal id"),
        },
        async execute(args, context) {
          // TODO: mark the proposal dismissed.
          return "dismissed";
        },
      }),

      lessons_promote: tool({
        description: "Directly promote a note to a lesson (analyst path, bypasses the queue).",
        args: {
          note_key: tool.schema.string().describe("Note key"),
          summary: tool.schema.string().describe("Lesson summary"),
          tags: tool.schema.array(tool.schema.string()).optional().describe("Tags"),
        },
        async execute(args, context) {
          // TODO: promote directly, record promoter = analyst handle.
          return "promoted";
        },
      }),

      lessons_demote: tool({
        description: "Demote an active lesson.",
        args: {
          lesson_id: tool.schema.string().describe("Lesson id"),
        },
        async execute(args, context) {
          // TODO: mark the lesson demoted.
          return "demoted";
        },
      }),

      lessons_list: tool({
        description: "List lessons for this track.",
        args: {},
        async execute(args, context) {
          // TODO: return the active lessons for the track.
          return "[]";
        },
      }),

      lessons_show: tool({
        description: "Show a specific lesson.",
        args: {
          lesson_id: tool.schema.string().describe("Lesson id"),
        },
        async execute(args, context) {
          // TODO: return the lesson body.
          return "";
        },
      }),
    },
  };
};
