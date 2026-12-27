import { useEffect, useMemo, useState } from "react";

import { apiRequest } from "../services/api";

const QUICKSTART = `from guardaxis import GuardAxisClient, GuardAxisError

with GuardAxisClient(
    api_key="gx_your_application_credential",
    application_id="your-application-id",
    base_url="https://guardrails-2-0.onrender.com",
) as guardaxis:
    try:
        result = guardaxis.inspect(
            user_id="user_123",
            input="User-provided content",
        )
        if result.blocked:
            raise PermissionError(result.reason)
        print(result.decision, result.audit_id)
    except GuardAxisError:
        # Stop the model/tool path when GuardAxis is unavailable.
        raise`;

function formatDate(value) {
  if (!value) return "—";
  return new Date(value).toLocaleString();
}

export default function DeveloperWorkspace({ user, onLogout, onBack }) {
  const [applications, setApplications] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [credentials, setCredentials] = useState([]);
  const [activity, setActivity] = useState([]);
  const [status, setStatus] = useState(null);
  const [form, setForm] = useState({ name: "", slug: "" });
  const [credentialName, setCredentialName] = useState("local-development");
  const [revealedSecret, setRevealedSecret] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);

  const selected = useMemo(
    () => applications.find((item) => item.id === selectedId) || null,
    [applications, selectedId]
  );

  async function refreshApplications() {
    setLoading(true);
    try {
      const payload = await apiRequest("/applications");
      const next = Array.isArray(payload) ? payload : [];
      setApplications(next);
      setSelectedId((current) => current || next[0]?.id || "");
      setError("");
    } catch (requestError) {
      setError(requestError.message || "Applications could not be loaded.");
    } finally {
      setLoading(false);
    }
  }

  async function refreshSelected(applicationId) {
    if (!applicationId) return;
    try {
      const [nextCredentials, nextActivity, nextStatus] = await Promise.all([
        apiRequest(`/applications/${applicationId}/credentials`),
        apiRequest(`/applications/${applicationId}/activity`),
        apiRequest(`/applications/${applicationId}/developer-status`)
      ]);
      setCredentials(Array.isArray(nextCredentials) ? nextCredentials : []);
      setActivity(Array.isArray(nextActivity?.activity) ? nextActivity.activity : []);
      setStatus(nextStatus || null);
    } catch (requestError) {
      setError(requestError.message || "Application details could not be loaded.");
    }
  }

  useEffect(() => { refreshApplications(); }, []);
  useEffect(() => { refreshSelected(selectedId); }, [selectedId]);

  async function createApplication(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const created = await apiRequest("/applications", { method: "POST", body: form });
      setApplications((current) => [...current, created]);
      setSelectedId(created.id);
      setForm({ name: "", slug: "" });
      setNotice("Application registered.");
    } catch (requestError) {
      setError(requestError.message || "Application could not be created.");
    } finally {
      setBusy(false);
    }
  }

  async function createCredential(event) {
    event.preventDefault();
    if (!selectedId) return;
    setBusy(true);
    setError("");
    try {
      const created = await apiRequest(`/applications/${selectedId}/credentials`, { method: "POST", body: { name: credentialName } });
      setRevealedSecret(created.secret || "");
      setNotice("Credential created. Copy it now; it will not be shown again.");
      await refreshSelected(selectedId);
      await refreshApplications();
    } catch (requestError) {
      setError(requestError.message || "Credential could not be created.");
    } finally {
      setBusy(false);
    }
  }

  async function revokeCredential(credentialId) {
    if (!selectedId || !window.confirm("Revoke this credential? Existing integrations will stop working.")) return;
    setBusy(true);
    try {
      await apiRequest(`/applications/${selectedId}/credentials/${credentialId}`, { method: "DELETE" });
      setNotice("Credential revoked.");
      await refreshSelected(selectedId);
      await refreshApplications();
    } catch (requestError) {
      setError(requestError.message || "Credential could not be revoked.");
    } finally {
      setBusy(false);
    }
  }

  async function copy(value) {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  return <main className="developer-shell">
    <header className="developer-topbar"><button type="button" className="public-brand" onClick={onBack}><span className="security-mark" aria-hidden="true"><span /><span /><span /></span><span><strong>GuardAxis</strong><small>Developer workspace</small></span></button><div className="developer-top-actions"><span>{user?.email}</span><button type="button" onClick={onLogout}>Sign out</button></div></header>
    <div className="developer-layout"><aside className="developer-sidebar"><p className="eyebrow">Build with GuardAxis</p><h1>Developer workspace</h1><p>Create a real application, issue a credential, and put an authenticated inspection decision in your request path.</p><nav><a className="active" href="#applications">Applications</a><a href="#credentials">Credentials</a><a href="#onboarding">SDK onboarding</a><a href="#activity">Activity</a></nav></aside><section className="developer-content">
      {error && <div className="developer-error" role="alert">{error}</div>}
      {notice && <div className="developer-notice" role="status">{notice}</div>}
      <section id="applications" className="developer-section"><div className="developer-heading"><div><p className="panel-kicker">01 / Applications</p><h2>Registered workloads</h2><p>Applications are tenant-scoped backend records. The workspace never fabricates application data.</p></div><span className="developer-count">{loading ? "—" : applications.length}</span></div><div className="developer-two-column"><form className="developer-form" onSubmit={createApplication}><h3>Register an application</h3><label>Name<input required value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Support assistant" /></label><label>Slug<input required pattern="[a-z0-9-]+" value={form.slug} onChange={(event) => setForm({ ...form, slug: event.target.value })} placeholder="support-assistant" /></label><button type="submit" className="developer-primary" disabled={busy}>Create application</button></form><div className="developer-app-list">{loading ? <div className="developer-skeleton"><span /><span /><span /></div> : applications.length ? applications.map((application) => <button type="button" className={`developer-app-row ${selectedId === application.id ? "selected" : ""}`} key={application.id} onClick={() => { setSelectedId(application.id); setRevealedSecret(""); }}><span><small>{application.status}</small><strong>{application.name}</strong><em>{application.slug} · {application.credential_count || 0} active credentials</em></span><code>{application.id.slice(0, 8)}</code></button>) : <div className="developer-empty"><strong>No applications registered.</strong><p>Create the first workload from the form.</p></div>}</div></div></section>
      <section id="credentials" className="developer-section"><div className="developer-heading"><div><p className="panel-kicker">02 / Credentials</p><h2>{selected ? selected.name : "Choose an application"}</h2><p>Application credentials authenticate SDK requests. They are different from your operator session and are shown only once.</p></div></div>{selected ? <><form className="developer-inline-form" onSubmit={createCredential}><input required value={credentialName} onChange={(event) => setCredentialName(event.target.value)} placeholder="Credential name" /><button type="submit" className="developer-primary" disabled={busy}>Generate credential</button></form>{revealedSecret && <div className="developer-secret"><strong>Copy this now. It will not be displayed again.</strong><code>{revealedSecret}</code><button type="button" onClick={() => copy(revealedSecret)}>{copied ? "Copied" : "Copy credential"}</button></div>}<div className="developer-credential-list">{credentials.length ? credentials.map((credential) => <div className="developer-credential-row" key={credential.id}><span><strong>{credential.name}</strong><small>{credential.key_prefix}•••• · {credential.is_active ? "Active" : "Revoked"} · created {formatDate(credential.created_at)}</small></span>{credential.is_active && <button type="button" onClick={() => revokeCredential(credential.id)} disabled={busy}>Revoke</button>}</div>) : <p className="developer-empty">No credentials yet.</p>}</div></> : <div className="developer-empty">Create or select an application to manage credentials.</div>}</section>
      <section id="onboarding" className="developer-section developer-onboarding"><div className="developer-heading"><div><p className="panel-kicker">03 / SDK onboarding</p><h2>One real request, one enforceable decision.</h2><p>Install the HTTP SDK, authenticate with the application credential, and stop the model/tool path when GuardAxis is unavailable.</p></div><button type="button" className="developer-copy" onClick={() => copy(QUICKSTART)}>{copied ? "Copied" : "Copy quickstart"}</button></div><div className="developer-install"><code>pip install guardaxis</code><span>Python 3.11–3.13 · HTTP client included · optional embedded middleware extra</span></div><pre><code>{QUICKSTART}</code></pre><p className="developer-note">The remote client does not retry inspection POSTs because each request creates durable evidence. Use <code>guardaxis[embedded]</code> for the local deterministic middleware; native Rust acceleration remains optional.</p></section>
      <section id="activity" className="developer-section"><div className="developer-heading"><div><p className="panel-kicker">04 / Activity</p><h2>Application evidence</h2><p>Only activity linked to the selected tenant and application is shown.</p></div></div>{selected ? <><div className="developer-status-grid"><div><span>Enforcement</span><strong>{status?.enforcement?.status || "Loading"}</strong></div><div><span>Policy version</span><strong>{status?.enforcement?.policy_version || "—"}</strong></div><div><span>Generation</span><strong>{status?.enforcement?.generation ?? "—"}</strong></div></div><div className="developer-activity-list">{activity.length ? activity.map((item) => <div className="developer-activity-row" key={item.id}><span>{item.event_type}</span><strong>{item.decision || item.kind}</strong><small>{formatDate(item.created_at)} · {item.evidence_status}</small></div>) : <p className="developer-empty">No activity has been recorded for this application yet. Run the SDK quickstart with a valid credential.</p>}</div></> : <div className="developer-empty">Select an application to view policy and evidence state.</div>}</section>
    </section></div>
  </main>;
}
