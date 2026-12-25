import { useEffect, useMemo } from "react";
import { useDispatch, useSelector } from "react-redux";

import { addAlert, selectAlert, setAlertFilter } from "../store/reduxSlices";
import { formatTimestamp, riskColor, shortText, verdictBadge } from "../utils/formatters";

export default function AlertList({ alerts, onSelect, streamStatus }) {
  const dispatch = useDispatch();
  const filter = useSelector((state) => state.alerts.filter);

  const filteredAlerts = useMemo(() => {
    return alerts
      .filter((item) => filter.status === "ALL" || (item.assignment_status || "NEW").toUpperCase() === filter.status)
      .filter((item) => (item.conversation_risk_score || item.score || 0) >= filter.minRisk);
  }, [alerts, filter]);

  useEffect(() => {
    function onKeyDown(event) {
      if (event.key.toLowerCase() === "n" && filteredAlerts[0]) {
        onSelect(filteredAlerts[0]);
      }
      if (event.key.toLowerCase() === "a" && filteredAlerts[0]) {
        dispatch(addAlert({ ...filteredAlerts[0], assignment_status: "IN_PROGRESS" }));
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [dispatch, filteredAlerts, onSelect]);

  return (
    <section className="panel alert-panel flex h-full flex-col p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Live Escalations</p>
          <h2 className="text-xl font-semibold text-white">Alert Queue</h2>
        </div>
        <span className="rounded-full border border-white/10 px-3 py-1 text-xs text-slate-300">
          SSE {streamStatus}
        </span>
      </div>

      <div className="alert-filter-grid mb-4 grid gap-3 sm:grid-cols-2">
        <label className="text-sm text-slate-300">
          Status
          <select
            className="focus-ring mt-1 w-full rounded-2xl border border-white/10 bg-slate-950/60 px-3 py-2"
            value={filter.status}
            onChange={(event) => dispatch(setAlertFilter({ status: event.target.value }))}
          >
            <option value="ALL">All</option>
            <option value="PENDING">Pending</option>
            <option value="IN_PROGRESS">In Progress</option>
            <option value="COMPLETED">Completed</option>
          </select>
        </label>
        <label className="text-sm text-slate-300">
          Minimum Risk
          <input
            className="focus-ring mt-1 w-full rounded-2xl border border-white/10 bg-slate-950/60 px-3 py-2"
            type="range"
            min="0"
            max="100"
            value={filter.minRisk}
            onChange={(event) => dispatch(setAlertFilter({ minRisk: Number(event.target.value) }))}
          />
        </label>
      </div>

      <div className="alert-table overflow-hidden rounded-3xl border border-white/10">
        <div className="alert-table-head grid gap-3 bg-white/5 px-4 py-3 text-xs uppercase tracking-[0.18em] text-slate-400">
          <span>Conversation</span>
          <span>Stage</span>
          <span>Risk</span>
          <span>Status</span>
        </div>
        <div className="alert-table-body max-h-[32rem] overflow-y-auto">
          {filteredAlerts.map((alert) => (
            <button
              key={alert.audit_id}
              type="button"
              onClick={() => {
                dispatch(selectAlert(alert));
                onSelect(alert);
              }}
              className="alert-row focus-ring grid w-full gap-3 border-t border-white/5 px-4 py-4 text-left transition hover:bg-white/5"
            >
              <div>
                <p className="font-medium text-white">{alert.conv_id}</p>
                <p className="mt-1 text-xs text-slate-400">{shortText(alert.rationale || alert.reasoning_summary)}</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {(alert.taxonomy_categories || []).slice(0, 2).map((category) => (
                    <span
                      key={category}
                      className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-1 text-[10px] uppercase tracking-[0.14em] text-sky-100"
                    >
                      {category.replaceAll("_", " ")}
                    </span>
                  ))}
                </div>
                <p className="mt-1 text-xs text-slate-500">{formatTimestamp(alert.timestamp || alert.created_at)}</p>
              </div>
              <div className="text-sm text-slate-200">
                <p>{alert.attack_stage || "RECON"}</p>
                <p className="mt-1 text-xs text-slate-500">{alert.decision_source || "n/a"}</p>
              </div>
              <div>
                <span className={`inline-flex rounded-full border px-3 py-1 text-sm ${riskColor(alert.conversation_risk_score || alert.score || 0)}`}>
                  {alert.conversation_risk_score || Math.round(alert.score || 0)}
                </span>
              </div>
              <div>
                <span className={`inline-flex rounded-full px-3 py-1 text-sm ${verdictBadge(alert.verdict || alert.type)}`}>
                  {alert.assignment_status || alert.verdict || alert.type}
                </span>
              </div>
            </button>
          ))}
          {filteredAlerts.length === 0 && (
            <div className="px-4 py-8 text-center text-sm text-slate-400">No alerts match the current filters.</div>
          )}
        </div>
      </div>
    </section>
  );
}
