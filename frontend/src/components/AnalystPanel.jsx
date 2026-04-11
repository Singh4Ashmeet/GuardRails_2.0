import { useEffect, useState } from "react";

import { apiRequest } from "../services/api";

const ACTIONS = [
  { label: "ALLOW", value: "ALLOW", tone: "bg-emerald-500/90 text-slate-950" },
  { label: "ESCALATE", value: "ESCALATE_FURTHER", tone: "bg-orange-500/90 text-slate-950" },
  { label: "BLOCK", value: "BLOCK", tone: "bg-red-500/90 text-white" }
];

export default function AnalystPanel({ audit, onDecision }) {
  const [comment, setComment] = useState("");
  const [falsePositive, setFalsePositive] = useState(false);
  const [status, setStatus] = useState("idle");

  useEffect(() => {
    function onKeyDown(event) {
      if (!audit) {
        return;
      }
      if (event.key.toLowerCase() === "a") {
        submitDecision("ALLOW");
      }
      if (event.key.toLowerCase() === "e") {
        submitDecision("ESCALATE_FURTHER");
      }
      if (event.key.toLowerCase() === "b") {
        submitDecision("BLOCK");
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  async function submitDecision(action) {
    if (!audit) {
      return;
    }
    if (action !== "ALLOW" && !comment.trim()) {
      setStatus("comment-required");
      return;
    }
    setStatus("submitting");
    try {
      const payload = await apiRequest("/analyst/decision", {
        method: "POST",
        body: {
          audit_id: audit.audit_id,
          assignment_id: audit.assignment_id,
          action,
          verdict: action === "ESCALATE_FURTHER" ? "ESCALATE" : action,
          comment,
          is_false_positive: falsePositive
        }
      });
      setStatus("submitted");
      onDecision?.(payload);
    } catch (error) {
      setStatus(error.message);
    }
  }

  return (
    <section className="panel flex h-full flex-col p-5">
      <div className="mb-4">
        <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Decision Panel</p>
        <h2 className="text-xl font-semibold text-white">Analyst Action</h2>
      </div>

      <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-200">
        <p className="font-semibold text-white">{audit?.verdict || "No case selected"}</p>
        <p className="mt-2">Confidence: {audit?.confidence ?? "n/a"}</p>
        <p className="mt-1">Decision Source: {audit?.decision_source || "n/a"}</p>
        <p className="mt-1">Domain Pack: {audit?.domain_profile || "banking"}</p>
        <p className="mt-1">Output Guardrail: {audit?.output_action || "ALLOW"}</p>
        {(audit?.taxonomy_categories || []).length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {audit.taxonomy_categories.map((category) => (
              <span
                key={category}
                className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-1 text-[10px] uppercase tracking-[0.14em] text-sky-100"
              >
                {category.replaceAll("_", " ")}
              </span>
            ))}
          </div>
        )}
        {(audit?.output_reasons || []).length > 0 && (
          <p className="mt-3 text-xs text-slate-400">{audit.output_reasons[0]}</p>
        )}
      </div>

      <label className="mt-4 text-sm text-slate-300">
        Analyst Comment
        <textarea
          className="focus-ring mt-2 min-h-32 w-full rounded-3xl border border-white/10 bg-slate-950/70 px-4 py-3 text-sm text-white"
          value={comment}
          onChange={(event) => setComment(event.target.value)}
          placeholder="Required for block or further escalation."
        />
      </label>

      <label className="mt-3 flex items-center gap-3 text-sm text-slate-300">
        <input
          className="h-4 w-4 rounded border-white/20 bg-slate-900"
          type="checkbox"
          checked={falsePositive}
          onChange={(event) => setFalsePositive(event.target.checked)}
        />
        Mark as False Positive
      </label>

      <div className="mt-5 grid gap-3 sm:grid-cols-3">
        {ACTIONS.map((action) => (
          <button
            key={action.value}
            type="button"
            onClick={() => submitDecision(action.value)}
            className={`focus-ring rounded-2xl px-4 py-3 text-sm font-semibold ${action.tone}`}
          >
            {action.label}
          </button>
        ))}
      </div>

      <div className="mt-4 rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
        Status: {status}
      </div>
    </section>
  );
}
