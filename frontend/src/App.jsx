import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import { useDispatch, useSelector } from "react-redux";

import AlertList from "./components/AlertList";
import AnalystPanel from "./components/AnalystPanel";
import AssignmentQueue from "./components/AssignmentQueue";
import ConversationViewer from "./components/ConversationViewer";
import { useAuth } from "./hooks/useAuth";
import { useMetrics } from "./hooks/useMetrics";
import { useSSE } from "./hooks/useSSE";
import {
  addAlert,
  selectAlert,
  setAlerts,
  setAssignedConversations,
  setMetrics,
  toggleTheme
} from "./store/reduxSlices";
import { apiRequest } from "./services/api";

const AdminPanel = lazy(() => import("./components/AdminPanel"));
const ComplianceExport = lazy(() => import("./components/ComplianceExport"));
const MetricsDashboard = lazy(() => import("./components/MetricsDashboard"));

function LoginCard({ onLogin, loading, error }) {
  const [organizationSlug, setOrganizationSlug] = useState("guardaxis");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");

  return (
    <main className="flex min-h-screen items-center justify-center px-6">
      <section className="panel w-full max-w-xl p-8">
        <p className="text-xs uppercase tracking-[0.22em] text-slate-400">GuardAxis</p>
        <h1 className="mt-2 text-4xl font-semibold text-white">Operator Console</h1>
        <p className="mt-3 text-sm text-slate-300">
          Analyst triage, live escalations, and compliance review in one place.
        </p>
        <div className="mt-6 grid gap-4">
          <label className="text-sm text-slate-300">
            Organization
            <input
              className="focus-ring mt-2 w-full rounded-3xl border border-white/10 bg-slate-950/70 px-4 py-3"
              value={organizationSlug}
              onChange={(event) => setOrganizationSlug(event.target.value)}
              placeholder="guardaxis"
            />
          </label>
          <label className="text-sm text-slate-300">
            Email
            <input
              className="focus-ring mt-2 w-full rounded-3xl border border-white/10 bg-slate-950/70 px-4 py-3"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label className="text-sm text-slate-300">
            Password
            <input
              type="password"
              className="focus-ring mt-2 w-full rounded-3xl border border-white/10 bg-slate-950/70 px-4 py-3"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <label className="text-sm text-slate-300">
            Display Name
            <input
              className="focus-ring mt-2 w-full rounded-3xl border border-white/10 bg-slate-950/70 px-4 py-3"
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <button
            type="button"
            className="focus-ring rounded-3xl bg-blue-500 px-4 py-3 font-semibold text-white"
            onClick={() => onLogin(organizationSlug, email, password, name)}
          >
            {loading ? "Signing In..." : "Sign In"}
          </button>
          {error && <p className="text-sm text-red-300">{error}</p>}
        </div>
      </section>
    </main>
  );
}

export default function App() {
  const dispatch = useDispatch();
  const theme = useSelector((state) => state.ui.theme);
  const selectedAlert = useSelector((state) => state.alerts.selected);
  const alertItems = useSelector((state) => state.alerts.items);
  const assignedConversations = useSelector((state) => state.analyst.assignedConversations);
  const { user, loading, error, login, logout } = useAuth();
  const { metrics } = useMetrics();
  const [conversation, setConversation] = useState([]);
  const [caseData, setCaseData] = useState(null);

  const refreshQueue = useCallback(async () => {
    const payload = await apiRequest("/analyst/queue");
    dispatch(setAssignedConversations(payload));
    dispatch(setAlerts(payload));
    return payload;
  }, [dispatch]);

  useEffect(() => {
    document.documentElement.classList.toggle("light", theme === "light");
  }, [theme]);

  useEffect(() => {
    if (metrics) {
      dispatch(setMetrics(metrics));
    }
  }, [dispatch, metrics]);

  const handleStreamEvent = useCallback((event) => {
    if (event.type === "heartbeat") {
      return;
    }
    dispatch(addAlert(event));
  }, [dispatch]);

  const { status: streamStatus } = useSSE("/api/alerts/stream", handleStreamEvent);

  async function loadCaseSummary(alert) {
    dispatch(selectAlert(alert));
    if (!alert?.audit_id) {
      setCaseData(null);
      return;
    }
    const payload = await apiRequest(`/analyst/case/${alert.audit_id}`);
    setCaseData(payload);
    setConversation(payload.conversation || []);
    if (payload?.audit) {
      dispatch(selectAlert({ ...alert, ...payload.audit }));
    }
  }

  useEffect(() => {
    if (!user) {
      return;
    }
    refreshQueue().catch(() => null);
  }, [refreshQueue, user]);

  const alerts = useMemo(() => alertItems || assignedConversations || [], [alertItems, assignedConversations]);

  if (!user) {
    return <LoginCard onLogin={login} loading={loading} error={error} />;
  }

  function LoadingPanel({ label }) {
    return (
      <section className="panel p-5 text-sm text-slate-400">
        Loading {label}...
      </section>
    );
  }

  return (
    <main className="min-h-screen px-4 py-4 lg:px-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-3xl border border-white/10 bg-slate-950/50 px-5 py-4">
        <div>
          <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Day 3 Pilot Console</p>
          <h1 className="text-2xl font-semibold text-white">GuardAxis Enterprise Operator View</h1>
        </div>
        <div className="flex items-center gap-3">
          <button type="button" className="focus-ring rounded-full border border-white/10 px-4 py-2 text-sm text-slate-200" onClick={() => dispatch(toggleTheme())}>
            {theme === "dark" ? "Light Mode" : "Dark Mode"}
          </button>
          <button type="button" className="focus-ring rounded-full bg-white px-4 py-2 text-sm font-semibold text-slate-950" onClick={logout}>
            Sign Out
          </button>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.1fr,1.3fr,0.95fr]">
        <div className="grid gap-4">
          <AlertList alerts={alerts} onSelect={loadCaseSummary} streamStatus={streamStatus} />
          <AssignmentQueue assignments={assignedConversations} onSelect={loadCaseSummary} />
        </div>
        <div className="grid gap-4">
          <ConversationViewer
            conversation={conversation}
            audit={caseData?.audit || selectedAlert}
            caseData={caseData}
          />
          <Suspense fallback={<LoadingPanel label="metrics" />}>
            <MetricsDashboard metrics={metrics} />
          </Suspense>
        </div>
        <div className="grid gap-4">
          <AnalystPanel
            audit={caseData?.audit || selectedAlert}
            onDecision={async () => {
              if (selectedAlert) {
                await refreshQueue().catch(() => null);
                await loadCaseSummary(selectedAlert);
              }
            }}
          />
          <Suspense fallback={<LoadingPanel label="compliance tools" />}>
            <ComplianceExport selectedConversation={selectedAlert} />
          </Suspense>
          <Suspense fallback={<LoadingPanel label="admin tools" />}>
            <AdminPanel user={user} />
          </Suspense>
        </div>
      </div>
    </main>
  );
}
