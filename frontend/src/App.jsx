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

function SecurityMark() {
  return (
    <span className="security-mark" aria-hidden="true">
      <span />
      <span />
      <span />
    </span>
  );
}

function LiveIndicator({ label = "Systems nominal" }) {
  return (
    <span className="live-indicator">
      <span className="live-dot" />
      {label}
    </span>
  );
}

function LoginCard({ onLogin, loading, error }) {
  const [organizationSlug, setOrganizationSlug] = useState("guardaxis");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");

  return (
    <main className="login-page">
      <section className="login-story">
        <div className="login-story-top">
          <div className="brand-lockup">
            <SecurityMark />
            <div>
              <span className="brand-name">GuardAxis</span>
              <span className="brand-kicker">Security control plane</span>
            </div>
          </div>
          <LiveIndicator label="Production environment" />
        </div>
        <div className="login-story-copy">
          <p className="eyebrow">Operator surface / 01</p>
          <h1>Make every risky conversation visible.</h1>
          <p>
            A focused command center for triage, policy decisions, and evidence-led review across your AI estate.
          </p>
        </div>
        <div className="story-stat-grid">
          <div><strong>24/7</strong><span>signal coverage</span></div>
          <div><strong>Fail closed</strong><span>by default</span></div>
          <div><strong>Traceable</strong><span>every decision</span></div>
        </div>
      </section>

      <section className="login-panel-wrap">
        <div className="login-panel">
          <div className="login-heading">
            <p className="eyebrow">Authorized access</p>
            <h2>Welcome back.</h2>
            <p>Sign in to continue to your operator workspace.</p>
          </div>
          <div className="login-form">
            <label>
              Organization
              <input
                className="focus-ring"
                value={organizationSlug}
                onChange={(event) => setOrganizationSlug(event.target.value)}
                placeholder="guardaxis"
              />
            </label>
            <label>
              Email
              <input className="focus-ring" value={email} onChange={(event) => setEmail(event.target.value)} />
            </label>
            <label>
              Password
              <input
                type="password"
                className="focus-ring"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </label>
            <label>
              Display name <span className="optional">optional</span>
              <input className="focus-ring" value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <button
              type="button"
              className="focus-ring login-submit"
              onClick={() => onLogin(organizationSlug, email, password, name)}
            >
              {loading ? "Authenticating" : "Enter workspace"}
              <span aria-hidden="true">↗</span>
            </button>
            {error && <p className="form-error">{error}</p>}
          </div>
          <p className="login-footnote">Access is provisioned by your GuardAxis administrator.</p>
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
    <main className="app-shell">
      <header className="topbar">
        <div className="brand-lockup">
          <SecurityMark />
          <div>
            <span className="brand-name">GuardAxis</span>
            <span className="brand-kicker">Operator console</span>
          </div>
        </div>
        <div className="topbar-center">
          <span className="topbar-label">Workspace</span>
          <span className="topbar-value">{user?.organization_slug || "guardaxis"}</span>
        </div>
        <div className="topbar-actions">
          <LiveIndicator />
          <button type="button" className="icon-button focus-ring" onClick={() => dispatch(toggleTheme())} aria-label="Toggle theme">
            {theme === "dark" ? "☼" : "◐"}
          </button>
          <button type="button" className="signout-button focus-ring" onClick={logout}>Sign out</button>
        </div>
      </header>

      <div className="workspace-bar">
        <div>
          <p className="eyebrow">Security operations / overview</p>
          <h1>Operator workspace</h1>
        </div>
        <div className="workspace-meta">
          <span>Role <strong>{user?.roles?.[0] || "OPERATOR"}</strong></span>
          <span className="meta-divider" />
          <span>Live stream <strong>{streamStatus}</strong></span>
        </div>
      </div>

      <div className="workspace-grid grid gap-4 xl:grid-cols-[1.1fr,1.3fr,0.95fr]">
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
