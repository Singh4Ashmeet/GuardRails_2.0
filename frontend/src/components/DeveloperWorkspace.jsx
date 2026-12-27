import { useEffect, useState } from "react";

import { apiRequest } from "../services/api";

const SDK_SNIPPET = `from guardaxis import GuardAxis\n\nguard = GuardAxis()\n\ninput_decision = guard.inspect_input(message)\nif input_decision.blocked:\n    return "Request blocked"\n\ntool_decision = guard.inspect_tool_call(tool_name, tool_args)\nif tool_decision.blocked:\n    raise PermissionError(tool_decision.reason)`;

export default function DeveloperWorkspace({ user, onLogout, onBack }) {
  const [applications, setApplications] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    apiRequest("/applications")
      .then((payload) => { if (active) setApplications(Array.isArray(payload) ? payload : []); })
      .catch((requestError) => { if (active) setError(requestError.message || "Applications could not be loaded."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  async function copySnippet() {
    await navigator.clipboard.writeText(SDK_SNIPPET);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  return <main className="developer-shell">
    <header className="developer-topbar"><button type="button" className="public-brand" onClick={onBack}><span className="security-mark" aria-hidden="true"><span /><span /><span /></span><span><strong>GuardAxis</strong><small>Developer workspace</small></span></button><div className="developer-top-actions"><span>{user?.email}</span><button type="button" onClick={onLogout}>Sign out</button></div></header>
    <div className="developer-layout"><aside className="developer-sidebar"><p className="eyebrow">Build with GuardAxis</p><h1>Developer workspace</h1><p>Connect an application, install the middleware, and inspect the event boundary.</p><nav><a className="active" href="#applications">Applications</a><a href="#onboarding">SDK onboarding</a><a href="#boundary">Event boundary</a></nav></aside><section className="developer-content">
      <section id="applications" className="developer-section"><div className="developer-heading"><div><p className="panel-kicker">01 / Applications</p><h2>Registered workloads</h2><p>Applications visible to your organization. Secrets are never returned from this list.</p></div><span className="developer-count">{loading ? "—" : applications.length}</span></div>{loading ? <div className="developer-skeleton" aria-label="Loading applications"><span /><span /><span /></div> : error ? <div className="developer-error">{error}</div> : applications.length ? <div className="developer-app-list">{applications.map((application) => <article key={application.id}><div><span>{application.status}</span><h3>{application.name}</h3><p>{application.slug} · {application.credential_count || 0} active credential{application.credential_count === 1 ? "" : "s"}</p></div><strong>{application.id.slice(0, 8)}</strong></article>)}</div> : <div className="developer-empty"><strong>No applications registered.</strong><p>Ask an organization administrator to register the first AI workload.</p></div>}</section>
      <section id="onboarding" className="developer-section developer-onboarding"><div className="developer-heading"><div><p className="panel-kicker">02 / SDK onboarding</p><h2>Put the decision point in the request path.</h2><p>The current SDK exposes bounded input, output, tool, authorization, and event methods.</p></div><button type="button" className="developer-copy" onClick={copySnippet}>{copied ? "Copied" : "Copy example"}</button></div><pre><code>{SDK_SNIPPET}</code></pre><p className="developer-note">Native Rust execution is available when the PyO3 wheel is installed; source checkouts report the explicit fallback state through SDK health.</p></section>
      <section id="boundary" className="developer-section"><div className="developer-heading"><div><p className="panel-kicker">03 / Event boundary</p><h2>Redacted events, tenant-scoped records.</h2><p>Decision events should be sent through the authenticated application boundary. The backend stores hashes and safe details, never raw API secrets.</p></div></div><div className="developer-boundary"><span>POST</span><code>/events</code><span>x-api-key</span><strong>application credential</strong></div></section>
    </section></div>
  </main>;
}

