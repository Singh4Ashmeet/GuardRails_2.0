import { useEffect, useState } from "react";

import { apiRequest } from "../services/api";

export default function AdminPanel({ user }) {
  const [users, setUsers] = useState([]);
  const [systemStatus, setSystemStatus] = useState(null);

  useEffect(() => {
    if (!user?.roles?.includes("ADMIN")) {
      return;
    }
    apiRequest("/admin/users").then(setUsers).catch(() => null);
    apiRequest("/admin/system/status").then(setSystemStatus).catch(() => null);
  }, [user]);

  if (!user?.roles?.includes("ADMIN")) {
    return (
      <section className="panel p-5">
        <p className="text-sm text-slate-400">Admin tools are only visible to administrators.</p>
      </section>
    );
  }

  return (
    <section className="panel admin-panel flex h-full flex-col p-5">
      <div className="mb-4">
        <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Admin Panel</p>
        <h2 className="text-xl font-semibold text-white">Operator Directory</h2>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4">
          <p className="text-sm font-semibold text-white">Users</p>
          <div className="mt-3 space-y-2">
            {users.map((operator) => (
              <div key={operator.id} className="rounded-2xl border border-white/5 bg-slate-950/50 p-3 text-sm text-slate-300">
                <p className="font-semibold text-white">{operator.email}</p>
                <p>{operator.roles?.join(", ")}</p>
              </div>
            ))}
          </div>
        </div>
        <div className="rounded-3xl border border-white/10 bg-white/5 p-4">
          <p className="text-sm font-semibold text-white">System Status</p>
          {systemStatus?.versions && (
            <div className="mt-3 rounded-2xl border border-white/10 bg-slate-950/50 p-3 text-xs text-slate-300">
              <p>Domain: {systemStatus.domain_pack}</p>
              <p>
                Versions: app {systemStatus.versions.app} | policy {systemStatus.versions.policy} | signals {systemStatus.versions.signals} | taxonomy {systemStatus.versions.taxonomy}
              </p>
              <p>
                LLM: {systemStatus.llm?.provider}:{systemStatus.llm?.model}
              </p>
            </div>
          )}
          <pre className="admin-json mt-3 whitespace-pre-wrap text-xs text-slate-300">
            {JSON.stringify(systemStatus, null, 2)}
          </pre>
        </div>
      </div>
    </section>
  );
}
