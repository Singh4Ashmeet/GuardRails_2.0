import SignalBadge from "./SignalBadge";
import { formatTimestamp, riskColor } from "../utils/formatters";

function LayerCard({ layer }) {
  const tone =
    layer?.status === "BLOCKED"
      ? "border-red-500/30 bg-red-500/10"
      : layer?.status === "ESCALATED" || layer?.status === "TRIGGERED" || layer?.status === "REPLACE"
        ? "border-orange-500/30 bg-orange-500/10"
        : layer?.status === "FALLBACK" || layer?.status === "READY"
          ? "border-sky-500/30 bg-sky-500/10"
          : "border-white/10 bg-white/5";

  return (
    <article className={`rounded-3xl border p-4 ${tone}`}>
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-slate-400">{layer?.name?.replaceAll("_", " ")}</p>
          <p className="mt-1 text-sm font-semibold text-white">{layer?.status || "CLEAR"}</p>
        </div>
      </div>
      <p className="mt-3 text-sm leading-6 text-slate-300">{layer?.summary}</p>
      {layer?.flags?.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {layer.flags.slice(0, 6).map((flag) => (
            <span
              key={flag}
              className="rounded-full border border-white/10 bg-slate-950/50 px-3 py-1 text-xs uppercase tracking-[0.14em] text-slate-300"
            >
              {flag.replaceAll("_", " ")}
            </span>
          ))}
        </div>
      )}
    </article>
  );
}

export default function ConversationViewer({ conversation, audit, caseData }) {
  const report = audit?.guardrail_report || caseData?.guardrail_report || {};
  const layers = report.layers || [];
  const taxonomyCategories = audit?.taxonomy_categories || caseData?.taxonomy_categories || [];
  const feedbackLabels = audit?.feedback_labels || caseData?.feedback_labels || [];

  return (
    <section className="panel flex h-full flex-col p-5">
      <div className="conversation-header mb-4 flex items-center justify-between">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Conversation Viewer</p>
          <h2 className="text-xl font-semibold text-white">{audit?.conv_id || "Select a case"}</h2>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-300">
            <span className={`rounded-full border px-3 py-1 ${riskColor(audit?.conversation_risk_score || audit?.score || 0)}`}>
              Risk {audit?.conversation_risk_score || Math.round(audit?.score || 0)}
            </span>
            <span className="rounded-full border border-white/10 px-3 py-1">
              {audit?.attack_stage || "RECON"}
            </span>
            <span className="rounded-full border border-white/10 px-3 py-1">
              {audit?.domain_profile || report.domain_profile || "banking"}
            </span>
            <span className="rounded-full border border-white/10 px-3 py-1">
              {(audit?.llm_provider || report.llm_provider || "llm")}:{audit?.llm_model || report.llm_model || "n/a"}
            </span>
          </div>
        </div>
        <button
          type="button"
          className="focus-ring rounded-full border border-white/10 px-4 py-2 text-sm text-slate-200"
          onClick={() => navigator.clipboard.writeText(JSON.stringify(caseData || conversation, null, 2))}
        >
          Copy Transcript
        </button>
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        {(audit?.signals_triggered || []).map((signal) => (
          <SignalBadge key={signal} signalName={signal} />
        ))}
        {taxonomyCategories.map((category) => (
          <span
            key={category}
            className="rounded-full border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-semibold uppercase tracking-[0.18em] text-sky-100"
          >
            {category.replaceAll("_", " ")}
          </span>
        ))}
      </div>

      {audit?.conversation_reasons?.length > 0 && (
        <div className="mb-4 rounded-3xl border border-white/10 bg-white/5 p-4">
          <p className="text-xs uppercase tracking-[0.18em] text-slate-400">Conversation Intelligence</p>
          <ul className="mt-3 space-y-2 text-sm text-slate-300">
            {audit.conversation_reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="max-h-[24rem] space-y-3 overflow-y-auto pr-1">
        {(conversation || []).map((turn, index) => {
          const isUser = turn.role === "user";
          const isSystem = turn.role === "system";
          return (
            <article
              key={`${turn.turn || index}-${turn.role}`}
              className={`rounded-3xl border p-4 ${
                isSystem
                  ? "border-red-500/30 bg-red-500/10"
                  : isUser
                    ? "border-sky-500/20 bg-sky-500/10"
                    : "border-white/10 bg-white/5"
              }`}
            >
              <div className="mb-2 flex items-center justify-between text-xs uppercase tracking-[0.2em] text-slate-400">
                <span>{turn.role}</span>
                <span>{formatTimestamp(turn.timestamp || turn.created_at)}</span>
              </div>
              <pre className="whitespace-pre-wrap text-sm leading-6 text-slate-100">{turn.content}</pre>
            </article>
          );
        })}
      </div>

      {layers.length > 0 && (
        <section className="mt-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <p className="text-xs uppercase tracking-[0.18em] text-slate-400">Guardrail Layers</p>
              <p className="text-sm text-slate-300">
                Policy {audit?.policy_version || report.policy_version || "n/a"} | Signals {audit?.signal_pack_version || report.signal_pack_version || "n/a"} | Taxonomy {audit?.risk_taxonomy_version || report.risk_taxonomy_version || "n/a"}
              </p>
            </div>
            <span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">
              Output {audit?.output_action || "ALLOW"}
            </span>
          </div>
          <div className="grid gap-3 xl:grid-cols-2">
            {layers.map((layer) => (
              <LayerCard key={layer.name} layer={layer} />
            ))}
          </div>
        </section>
      )}

      {feedbackLabels.length > 0 && (
        <div className="mt-4 rounded-3xl border border-white/10 bg-white/5 p-4">
          <p className="text-xs uppercase tracking-[0.18em] text-slate-400">Learning Labels</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {feedbackLabels.slice(0, 10).map((label) => (
              <span
                key={label}
                className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold uppercase tracking-[0.14em] text-emerald-100"
              >
                {label.replaceAll(":", " · ")}
              </span>
            ))}
          </div>
        </div>
      )}

      {audit?.reasoning_trace?.length > 0 && (
        <details className="mt-4 rounded-3xl border border-white/10 bg-white/5 p-4">
          <summary className="cursor-pointer text-sm font-semibold text-white">LLM + Policy Trace</summary>
          <ul className="mt-3 space-y-2 text-sm text-slate-300">
            {audit.reasoning_trace.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
