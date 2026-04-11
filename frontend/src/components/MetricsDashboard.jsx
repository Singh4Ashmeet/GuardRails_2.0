import {
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";

export default function MetricsDashboard({ metrics }) {
  const dashboard = metrics?.dashboard || {};
  const cards = dashboard.cards || {};
  const latency = dashboard.latency || {};
  const timeline = dashboard.timeline_15m || [];
  const runtime = metrics?.runtime || {};
  const guardrails = metrics?.guardrails || {};
  const providerCalls = guardrails.llm_provider_calls || runtime.llm_provider_calls || {};
  const topProvider = Object.entries(providerCalls)[0];

  return (
    <section className="panel flex h-full flex-col p-5">
      <div className="mb-4">
        <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Metrics Dashboard</p>
        <h2 className="text-xl font-semibold text-white">Operational Health</h2>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[
          ["PASS", cards.pass_count || metrics?.pass_count || 0],
          ["ESCALATE", cards.escalate_count || metrics?.escalate_count || 0],
          ["BLOCK", cards.block_count || metrics?.block_count || 0],
          ["Avg Latency", `${cards.avg_latency_ms || metrics?.avg_latency_ms || 0} ms`]
        ].map(([label, value]) => (
          <div key={label} className="rounded-3xl border border-white/10 bg-white/5 p-4">
            <p className="text-xs uppercase tracking-[0.18em] text-slate-400">{label}</p>
            <p className="mt-2 text-2xl font-semibold text-white">{value}</p>
          </div>
        ))}
      </div>

      <div className="mt-5 h-72 rounded-3xl border border-white/10 bg-slate-950/40 p-3">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={timeline}>
            <XAxis dataKey="bucket" hide />
            <YAxis stroke="#94a3b8" />
            <Tooltip />
            <Line type="monotone" dataKey="PASS" stroke="#10B981" strokeWidth={2} dot={false} />
            <Line type="monotone" dataKey="ESCALATE" stroke="#F97316" strokeWidth={2} dot={false} />
            <Line type="monotone" dataKey="BLOCK" stroke="#EF4444" strokeWidth={2} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          P50 {latency.p50_ms || metrics?.latency_p50_ms || 0} ms
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          P95 {latency.p95_ms || metrics?.latency_p95_ms || 0} ms
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          P99 {latency.p99_ms || metrics?.latency_p99_ms || 0} ms
        </div>
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          Output Redactions {guardrails.output_redactions || runtime.output_redactions || 0}
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          Output Replacements {guardrails.output_replacements || runtime.output_replacements || 0}
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          Feedback Candidates {guardrails.feedback_candidates || runtime.feedback_candidates || 0}
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4 text-sm text-slate-300">
          Provider {topProvider ? `${topProvider[0]} (${topProvider[1]})` : "n/a"}
        </div>
      </div>
    </section>
  );
}
