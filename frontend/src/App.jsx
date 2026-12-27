import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import { useDispatch, useSelector } from "react-redux";

import AlertList from "./components/AlertList";
import AnalystPanel from "./components/AnalystPanel";
import AssignmentQueue from "./components/AssignmentQueue";
import ConversationViewer from "./components/ConversationViewer";
import DemoBot from "./components/DemoBot";
import PublicPage, { isPublicPath } from "./components/PublicPage";
import DeveloperWorkspace from "./components/DeveloperWorkspace";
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

const ROUTE_META = {
  "/workspace": {
    eyebrow: "Security operations / overview",
    title: "Operator workspace",
    description: "A quiet view of what needs attention now."
  },
  "/workspace/queue": {
    eyebrow: "Security operations / queue",
    title: "Live queue",
    description: "Sort the signal, then move the right case into review."
  },
  "/workspace/cases": {
    eyebrow: "Security operations / review",
    title: "Case review",
    description: "Read the evidence and record the decision that closes the loop."
  },
  "/workspace/metrics": {
    eyebrow: "Security operations / telemetry",
    title: "Operational health",
    description: "See how the guardrails are behaving over time."
  },
  "/workspace/compliance": {
    eyebrow: "Security operations / evidence",
    title: "Compliance desk",
    description: "Package audit reports and sealed evidence when the record matters."
  },
  "/workspace/admin": {
    eyebrow: "Security operations / control",
    title: "Control room",
    description: "Manage operators and inspect the running system configuration."
  }
};

const WORKSPACE_NAV = [
  { path: "/workspace", label: "Overview", index: "01" },
  { path: "/workspace/queue", label: "Live queue", index: "02" },
  { path: "/workspace/cases", label: "Case review", index: "03" },
  { path: "/workspace/metrics", label: "Metrics", index: "04" },
  { path: "/workspace/compliance", label: "Compliance", index: "05" },
  { path: "/workspace/admin", label: "Control room", index: "06" }
];

function currentPath() {
  return window.location.pathname.replace(/\/$/, "") || "/";
}

function useRouter() {
  const [path, setPath] = useState(currentPath);

  useEffect(() => {
    const handlePopState = () => setPath(currentPath());
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  const navigate = useCallback((nextPath) => {
    if (currentPath() === nextPath) return;
    window.history.pushState({}, "", nextPath);
    window.scrollTo({ top: 0, behavior: "instant" });
    setPath(nextPath);
  }, []);

  return { path, navigate };
}

function SecurityMark() {
  return (
    <span className="security-mark" aria-hidden="true">
      <span />
      <span />
      <span />
    </span>
  );
}

function BrandLockup({ kicker = "Security control plane" }) {
  return (
    <div className="brand-lockup">
      <SecurityMark />
      <div>
        <span className="brand-name">GuardAxis</span>
        <span className="brand-kicker">{kicker}</span>
      </div>
    </div>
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

function LandingPage({ onNavigate }) {
  return (
    <main className="landing-page">
      <nav className="landing-nav" aria-label="Main navigation">
        <BrandLockup kicker="AI security operations" />
        <div className="landing-nav-links">
          <a href="#controls">Controls</a>
          <a href="#workflow">Workflow</a>
          <button type="button" className="nav-demo focus-ring" onClick={() => onNavigate("/demo")}>Try the bot</button>
          <button type="button" className="nav-signin focus-ring" onClick={() => onNavigate("/sign-in")}>
            Sign in <span aria-hidden="true">↗</span>
          </button>
        </div>
      </nav>

      <section className="landing-hero">
        <div className="landing-hero-copy">
          <p className="eyebrow">GuardAxis / Security operations</p>
          <h1>See the signal before it becomes the incident.</h1>
          <p className="landing-lede">
            GuardAxis gives security teams one deliberate place to triage risky AI conversations, verify policy decisions, and keep the evidence intact.
          </p>
          <div className="landing-actions">
            <button type="button" className="primary-action focus-ring" onClick={() => onNavigate("/sign-in")}>
              Enter the operator console <span aria-hidden="true">↗</span>
            </button>
            <a className="secondary-action" href="#controls">See the system <span aria-hidden="true">↓</span></a>
          </div>
          <div className="landing-trust-line">
            <LiveIndicator label="Production ready" />
            <span>Fail-closed policy enforcement</span>
          </div>
        </div>

        <div className="landing-preview" aria-label="GuardAxis operator console preview">
          <div className="preview-topline">
            <div>
              <span className="preview-kicker">Operator console</span>
              <strong>Live signal desk</strong>
            </div>
            <LiveIndicator label="Streaming" />
          </div>
          <div className="preview-rule" />
          <div className="preview-body">
            <div className="preview-rail">
              <span className="preview-rail-mark active">01</span>
              <span className="preview-rail-mark">02</span>
              <span className="preview-rail-mark">03</span>
              <span className="preview-rail-mark">04</span>
            </div>
            <div className="preview-feed">
              <div className="preview-feed-heading"><span>Priority queue</span><span>3 signals</span></div>
              <div className="preview-signal preview-signal-hot"><div><span className="signal-label">Escalated</span><strong>Credential harvesting pattern</strong></div><span className="signal-score">92</span></div>
              <div className="preview-signal"><div><span className="signal-label">Review</span><strong>Prompt injection / tool access</strong></div><span className="signal-score">78</span></div>
              <div className="preview-signal"><div><span className="signal-label">Monitoring</span><strong>Unusual output transformation</strong></div><span className="signal-score">64</span></div>
            </div>
          </div>
          <div className="preview-footer"><span>Policy v1 active</span><span>Evidence sealed</span><span>0 blind spots</span></div>
        </div>
      </section>

      <section className="landing-proof" aria-label="Product principles">
        <div><strong>01</strong><span>Detect</span><p>Surface the conversations that need a human.</p></div>
        <div><strong>02</strong><span>Decide</span><p>Give analysts the context to act with confidence.</p></div>
        <div><strong>03</strong><span>Prove</span><p>Keep every decision traceable and exportable.</p></div>
      </section>

      <section className="landing-section" id="controls">
        <div className="section-intro">
          <p className="eyebrow">A smaller surface for bigger decisions</p>
          <h2>Everything an operator needs. Nothing competing for attention.</h2>
        </div>
        <div className="control-grid">
          <article className="control-card control-card-wide"><span>01 / Signal intake</span><h3>One queue for the conversations that matter.</h3><p>Risk, attack stage, decision source, and assignment state stay visible without asking your team to hunt through tabs.</p></article>
          <article className="control-card"><span>02 / Evidence</span><h3>Review the why, not just the score.</h3><p>Open the transcript, triggered signals, guardrail layers, and reasoning trace in one case view.</p></article>
          <article className="control-card"><span>03 / Policy</span><h3>Fail closed when a dependency goes quiet.</h3><p>Health, policy state, and recovery are treated as operational signals—not hidden implementation details.</p></article>
        </div>
      </section>

      <section className="landing-section landing-workflow" id="workflow">
        <div className="workflow-copy"><p className="eyebrow">The operator loop</p><h2>From alert to accountable decision.</h2><p>GuardAxis turns a noisy event stream into a short, deliberate workflow your team can repeat under pressure.</p></div>
        <div className="workflow-steps"><div><span>01</span><strong>Prioritize</strong><p>Risk-ranked live queue with filters that stay out of the way.</p></div><div><span>02</span><strong>Investigate</strong><p>Conversation context and guardrail evidence beside the case.</p></div><div><span>03</span><strong>Resolve</strong><p>Analyst action, sealed evidence, and a durable audit trail.</p></div></div>
      </section>

      <section className="landing-cta"><div><p className="eyebrow">Ready when you are</p><h2>Open your security desk.</h2></div><button type="button" className="primary-action focus-ring" onClick={() => onNavigate("/sign-in")}>Sign in to GuardAxis <span aria-hidden="true">↗</span></button></section>
      <footer className="landing-footer"><BrandLockup kicker="Security control plane" /><span>© 2026 GuardAxis</span><span>Built for accountable AI operations.</span></footer>
    </main>
  );
}

function LoginCard({ onLogin, onBack, loading, error }) {
  const [organizationSlug, setOrganizationSlug] = useState("guardaxis");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");

  function submit(event) {
    event.preventDefault();
    onLogin(organizationSlug, email, password, name);
  }

  return (
    <main className="login-page">
      <section className="login-story">
        <div className="login-story-top"><button type="button" className="back-link focus-ring" onClick={onBack}>← Back to GuardAxis</button><LiveIndicator label="Production environment" /></div>
        <div className="login-story-copy"><p className="eyebrow">Authorized access / 01</p><h1>Make every risky conversation visible.</h1><p>A focused command center for triage, policy decisions, and evidence-led review across your AI estate.</p></div>
        <div className="story-stat-grid"><div><strong>24/7</strong><span>signal coverage</span></div><div><strong>Fail closed</strong><span>by default</span></div><div><strong>Traceable</strong><span>every decision</span></div></div>
      </section>
      <section className="login-panel-wrap">
        <div className="login-panel">
          <div className="login-heading"><BrandLockup kicker="Operator console" /><h2>Welcome back.</h2><p>Sign in to continue to your operator workspace.</p></div>
          <form className="login-form" onSubmit={submit}>
            <label>Organization<input autoFocus className="focus-ring" value={organizationSlug} onChange={(event) => setOrganizationSlug(event.target.value)} placeholder="guardaxis" /></label>
            <label>Email<input className="focus-ring" type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" /></label>
            <label>Password<input className="focus-ring" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" /></label>
            <label>Display name <span className="optional">optional</span><input className="focus-ring" value={name} onChange={(event) => setName(event.target.value)} autoComplete="name" /></label>
            <button type="submit" className="focus-ring login-submit" disabled={loading}>{loading ? "Authenticating" : "Enter workspace"}<span aria-hidden="true">↗</span></button>
            {error && <p className="form-error">{error}</p>}
          </form>
          <p className="login-footnote">Access is provisioned by your GuardAxis administrator.</p>
        </div>
      </section>
    </main>
  );
}

function LoadingPanel({ label }) {
  return <section className="panel loading-panel">Loading {label}...</section>;
}

function OverviewPage({ metrics, assignments, onNavigate }) {
  const dashboard = metrics?.dashboard || {};
  const cards = dashboard.cards || {};
  const stats = [["Signals reviewed", cards.total_count || metrics?.total_count || 0], ["Escalated", cards.escalate_count || metrics?.escalate_count || 0], ["Blocked", cards.block_count || metrics?.block_count || 0]];

  return (
    <div className="page-stack">
      <section className="overview-stat-grid">{stats.map(([label, value], index) => <div className={`overview-stat overview-stat-${index + 1}`} key={label}><span>{label}</span><strong>{value}</strong><small>{index === 0 ? "last 24 hours" : "requires attention"}</small></div>)}</section>
      <section className="overview-grid">
        <div className="panel overview-focus"><div className="section-heading"><div><p className="panel-kicker">Next action</p><h2>Keep the queue moving.</h2></div><button type="button" className="text-action focus-ring" onClick={() => onNavigate("/workspace/queue")}>Open queue ↗</button></div><p>Start with the highest-risk signal, review its evidence, and leave the queue with a recorded decision.</p><div className="focus-flow"><span>Queue</span><i>→</i><span>Review</span><i>→</i><span>Resolve</span></div></div>
        <div className="panel overview-status"><p className="panel-kicker">Control status</p><div className="status-row"><LiveIndicator label="Policy registry" /><strong>Recovered</strong></div><div className="status-row"><LiveIndicator label="PostgreSQL" /><strong>Healthy</strong></div><div className="status-row"><LiveIndicator label="Redis" /><strong>Healthy</strong></div></div>
      </section>
      <section className="panel overview-assignments"><div className="section-heading"><div><p className="panel-kicker">Assigned to you</p><h2>Current queue</h2></div><button type="button" className="text-action focus-ring" onClick={() => onNavigate("/workspace/queue")}>View all ↗</button></div><div className="overview-assignment-list">{(assignments || []).slice(0, 3).map((item) => <button type="button" className="overview-assignment focus-ring" key={item.assignment_id || item.audit_id} onClick={() => onNavigate("/workspace/queue")}><span><strong>{item.conv_id}</strong><small>{item.attack_stage || "RECON"} · Risk {item.conversation_risk_score || Math.round(item.score || 0)}</small></span><em>↗</em></button>)}{!(assignments || []).length && <p className="empty-state">No assignments yet.</p>}</div></section>
    </div>
  );
}

function WorkspaceLayout({ user, theme, streamStatus, path, navigate, onToggleTheme, onLogout, children }) {
  const meta = ROUTE_META[path] || ROUTE_META["/workspace"];

  return (
    <main className="app-shell">
      <header className="topbar"><button type="button" className="brand-button focus-ring" onClick={() => navigate("/workspace")}><BrandLockup kicker="Operator console" /></button><div className="topbar-center"><span className="topbar-label">Workspace</span><span className="topbar-value">{user?.organization_slug || "guardaxis"}</span></div><div className="topbar-actions"><LiveIndicator /><button type="button" className="text-action focus-ring" onClick={() => navigate("/developer")}>Developer</button><button type="button" className="icon-button focus-ring" onClick={onToggleTheme} aria-label="Toggle theme">{theme === "dark" ? "☼" : "◐"}</button><button type="button" className="signout-button focus-ring" onClick={onLogout}>Sign out</button></div></header>
      <div className="workspace-layout">
        <aside className="sidebar"><div className="sidebar-context"><span className="sidebar-context-label">Current workspace</span><strong>{user?.organization_slug || "guardaxis"}</strong><span className="sidebar-context-status"><span className="live-dot" />Secure session</span></div><nav className="workspace-nav" aria-label="Workspace navigation"><span className="sidebar-label">Navigate</span>{WORKSPACE_NAV.map((item) => <button type="button" key={item.path} className={`workspace-nav-item focus-ring ${path === item.path ? "active" : ""}`} onClick={() => navigate(item.path)} aria-current={path === item.path ? "page" : undefined}><span>{item.index}</span><strong>{item.label}</strong>{path === item.path && <em>↗</em>}</button>)}</nav><div className="sidebar-footer"><span className="sidebar-label">Session</span><p>{user?.email}</p><span>Role / {user?.roles?.[0] || "OPERATOR"}</span></div></aside>
        <section className="workspace-main"><div className="workspace-bar"><div><p className="eyebrow">{meta.eyebrow}</p><h1>{meta.title}</h1><p className="workspace-description">{meta.description}</p></div><div className="workspace-meta"><span>Role <strong>{user?.roles?.[0] || "OPERATOR"}</strong></span><span className="meta-divider" /><span>Live stream <strong>{streamStatus}</strong></span></div></div>{children}</section>
      </div>
    </main>
  );
}

export default function App() {
  const dispatch = useDispatch();
  const { path, navigate } = useRouter();
  const theme = useSelector((state) => state.ui.theme);
  const selectedAlert = useSelector((state) => state.alerts.selected);
  const alertItems = useSelector((state) => state.alerts.items);
  const assignedConversations = useSelector((state) => state.analyst.assignedConversations);
  const { user, loading, error, login, logout } = useAuth();
  const { metrics } = useMetrics(10000, Boolean(user));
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
    if (metrics) dispatch(setMetrics(metrics));
  }, [dispatch, metrics]);

  const handleStreamEvent = useCallback((event) => {
    if (event.type !== "heartbeat") dispatch(addAlert(event));
  }, [dispatch]);

  const { status: streamStatus } = useSSE("/api/alerts/stream", handleStreamEvent, Boolean(user));

  async function loadCaseSummary(alert) {
    dispatch(selectAlert(alert));
    if (!alert?.audit_id) {
      setCaseData(null);
      return;
    }
    const payload = await apiRequest(`/analyst/case/${alert.audit_id}`);
    setCaseData(payload);
    setConversation(payload.conversation || []);
    if (payload?.audit) dispatch(selectAlert({ ...alert, ...payload.audit }));
  }

  useEffect(() => {
    if (user) refreshQueue().catch(() => null);
  }, [refreshQueue, user]);

  useEffect(() => {
    if (user && path === "/sign-in") navigate("/workspace");
  }, [navigate, path, user]);

  const alerts = useMemo(() => alertItems || assignedConversations || [], [alertItems, assignedConversations]);

  async function handleLogin(organizationSlug, email, password, displayName) {
    try {
      await login(organizationSlug, email, password, displayName);
      navigate("/workspace");
    } catch {
      // useAuth exposes the message for the form.
    }
  }

  async function handleLogout() {
    await logout();
    navigate("/");
  }

  if (loading) return <div className="app-loading"><BrandLockup kicker="Loading secure session" /><span className="loading-line" /></div>;
  if (path === "/") return <LandingPage onNavigate={navigate} />;
  if (path === "/demo") return <DemoBot onBack={() => navigate("/")} onNavigate={navigate} />;
  if (isPublicPath(path)) return <PublicPage path={path} onNavigate={navigate} />;
  if (!user) return <LoginCard onLogin={handleLogin} onBack={() => navigate("/")} loading={loading} error={error} />;
  if (path === "/developer") return <DeveloperWorkspace user={user} onLogout={handleLogout} onBack={() => navigate("/")} />;
  const workspacePath = ROUTE_META[path] ? path : "/workspace";
  const workspaceContent = {
    "/workspace": <OverviewPage metrics={metrics} assignments={assignedConversations} onNavigate={navigate} />,
    "/workspace/queue": <div className="page-stack"><AlertList alerts={alerts} onSelect={(alert) => { loadCaseSummary(alert); navigate("/workspace/cases"); }} streamStatus={streamStatus} /><AssignmentQueue assignments={assignedConversations} onSelect={(alert) => { loadCaseSummary(alert); navigate("/workspace/cases"); }} /></div>,
    "/workspace/cases": <div className="case-layout"><ConversationViewer conversation={conversation} audit={caseData?.audit || selectedAlert} caseData={caseData} /><AnalystPanel audit={caseData?.audit || selectedAlert} onDecision={async () => { if (selectedAlert) { await refreshQueue().catch(() => null); await loadCaseSummary(selectedAlert); } }} /></div>,
    "/workspace/metrics": <Suspense fallback={<LoadingPanel label="metrics" />}><MetricsDashboard metrics={metrics} /></Suspense>,
    "/workspace/compliance": <Suspense fallback={<LoadingPanel label="compliance tools" />}><ComplianceExport selectedConversation={selectedAlert} /></Suspense>,
    "/workspace/admin": <Suspense fallback={<LoadingPanel label="admin tools" />}><AdminPanel user={user} /></Suspense>
  }[workspacePath];

  return <WorkspaceLayout user={user} theme={theme} streamStatus={streamStatus} path={workspacePath} navigate={navigate} onToggleTheme={() => dispatch(toggleTheme())} onLogout={handleLogout}>{workspaceContent}</WorkspaceLayout>;
}
