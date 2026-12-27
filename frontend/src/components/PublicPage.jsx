const PUBLIC_PAGES = {
  "/product": {
    eyebrow: "Product / enforcement",
    title: "Controls that stay close to the request.",
    intro: "GuardAxis combines local enforcement with an evidence and operations plane, so an AI application can keep making safe decisions during a control-plane outage.",
    sections: [
      ["Input", "Inspect prompts before they reach the model. Normalize signals, apply mandatory rules, and return an enforceable decision."],
      ["Tool calls", "Validate tool identity and bounded arguments before execution. High-impact tools can require an explicit authorization decision."],
      ["Output", "Inspect generated content, apply policy-driven transformations, and preserve a decision trace without storing raw secrets."],
    ],
  },
  "/platform": {
    eyebrow: "Platform / control plane",
    title: "One control plane for the work after the decision.",
    intro: "Applications, operators, policy governance, event intake, evidence, integrations, and readiness belong in one accountable system.",
    sections: [
      ["Applications", "Register the AI workloads that need protection and keep their event activity scoped to the right organization."],
      ["Operations", "Route risky conversations into a live queue where analysts can review evidence and record an action."],
      ["Governance", "Keep policy versions, failure modes, audit events, compliance exports, and key custody visible to the people responsible."],
    ],
  },
  "/middleware": {
    eyebrow: "Middleware / local plane",
    title: "A decision point inside the application path.",
    intro: "The Python SDK provides a small integration surface for input, output, tools, authorization, and event delivery. The deterministic core is being moved into Rust so the same semantics can serve the SDK and proxy.",
    sections: [
      ["Install", "The current SDK is available from the repository package and includes bounded arguments, local fail-closed checks, redaction, buffering, and event flush behavior."],
      ["Integrate", "Call inspect_input before the model, inspect_tool_call before execution, and inspect_output before returning generated content to a user."],
      ["Observe", "Send redacted decision events to the tenant-scoped event endpoint or drain them into an application-owned transport."],
    ],
    code: `from guardaxis import GuardAxis\n\nguard = GuardAxis()\ninput_decision = guard.inspect_input(user_message)\nif not input_decision.allowed:\n    return "Request blocked"`,
  },
  "/security": {
    eyebrow: "Security / operating model",
    title: "Fail closed when the answer is uncertain.",
    intro: "GuardAxis treats security decisions as an operational boundary: bounded inputs, scoped identities, explicit authorization evidence, and a record that can be verified later.",
    sections: [
      ["Identity", "Human operators and machine principals use separate paths. Organization and application scope are checked by the backend, not by the browser."],
      ["Evidence", "Tenant audit events use canonical details and a hash chain. The current implementation is tamper-evident; the full signed evidence WAL is still a planned milestone."],
      ["Readiness", "Health and readiness expose dependency state and policy recovery instead of hiding degraded infrastructure behind a green dashboard."],
    ],
  },
  "/integrations": {
    eyebrow: "Integrations / boundaries",
    title: "Connect the systems that already carry the work.",
    intro: "The platform has explicit integration boundaries for event delivery, SIEM forwarding, Redis-backed sessions, PostgreSQL persistence, OpenBao custody, and optional model providers.",
    sections: [
      ["OpenBao", "Tenant-bound secret and transit-key workflows are represented by control-plane services and tested with an isolated local harness."],
      ["SIEM", "Events can flow through a bounded outbox and hardened forwarder with SSRF and replay protections covered by the existing security tests."],
      ["Runtime", "Redis and PostgreSQL remain optional only where the endpoint contract says so; readiness reports unavailable dependencies explicitly."],
    ],
  },
  "/developers": {
    eyebrow: "Developers / build with GuardAxis",
    title: "Make the safe path easy to adopt.",
    intro: "The developer experience is being separated from the operator console. Start with the SDK, understand the decision contract, then connect an application to the evidence plane.",
    sections: [
      ["SDK", "Use the existing Python package for local inspection, tool restrictions, authorization checks, redacted events, and bounded delivery."],
      ["Proxy", "The first standalone proxy binary shares the Rust core and is intentionally loopback-only until its authenticated remote transport is complete."],
      ["Roadmap", "Rust-backed wheels, policy bundle conformance, application lifecycle APIs, and a dedicated developer workspace are active implementation milestones."],
    ],
  },
  "/docs": {
    eyebrow: "Documentation / current surface",
    title: "Read the contract before you ship the integration.",
    intro: "Documentation is organized around what exists, what is tested, and what remains planned. This avoids turning architecture proposals into product claims.",
    sections: [
      ["SDK guide", "Read docs/SDK.md for the current Python middleware API, event delivery, tool policy behavior, and examples."],
      ["Operations", "Read docs/OPERATIONS.md, docs/DEPLOYMENT.md, and docs/FAILURE_POLICY_RUNBOOK.md for the current service and policy workflows."],
      ["Architecture", "Read docs/TRD.md and docs/adr/ for the proposed hybrid core, signed bundles, authorization boundary, and evidence direction."],
    ],
  },
  "/architecture": {
    eyebrow: "Architecture / two planes",
    title: "Local enforcement. Central evidence.",
    intro: "GuardAxis keeps the synchronous security decision near the AI application while centralizing governance, investigation, and durable evidence.",
    sections: [
      ["Local plane", "Python SDK → Rust deterministic core → application model and tools. A standalone proxy will use the same core for higher-isolation deployments."],
      ["Central plane", "Application identity → authenticated event intake → detection and assignments → analyst decisions → audit and compliance export."],
      ["Boundary", "The local plane must remain useful during a control-plane outage. The central plane must never trust unverified client claims as authorization evidence."],
    ],
    diagram: true,
  },
  "/about": {
    eyebrow: "About / GuardAxis",
    title: "Built for accountable AI operations.",
    intro: "GuardAxis is an engineering project for making AI security decisions inspectable, enforceable, and operationally useful. Product and legal details that require a business owner remain deliberately unfilled.",
    sections: [
      ["What exists", "A FastAPI control plane, operator console, local Python SDK, policy registry, audit and SIEM services, OpenBao workflows, and an interactive middleware demo."],
      ["What is next", "Shared Rust enforcement, PyO3 packaging, an independent proxy, developer workflows, richer evidence durability, and a complete public trust surface."],
      ["How to evaluate", "Use the demo for the current product path, inspect the repository tests for evidence, and treat all roadmap language as planned until its implementation gate is closed."],
    ],
  },
  "/contact": {
    eyebrow: "Contact / review",
    title: "Bring the hard questions.",
    intro: "GuardAxis is currently presented as a product engineering project. No support mailbox, legal entity, SLA, or sales process has been supplied, so this page does not invent one.",
    sections: [
      ["Technical review", "Use the repository issues or the project owner’s approved channel for architecture and integration questions."],
      ["Security report", "Responsible disclosure details are drafted in the trust section and require an owner-controlled reporting address before publication."],
      ["Legal review", "Terms, privacy, acceptable use, and data-processing language are drafts until reviewed and approved by the responsible legal owner."],
    ],
  },
  "/privacy": {
    eyebrow: "Trust / privacy draft",
    title: "Privacy policy — draft for legal review.",
    intro: "This page is a non-binding product draft. It does not identify a legal entity, controller, DPO, jurisdiction, retention period, or subprocessors that have not been supplied and verified.",
    sections: [
      ["Data handled", "GuardAxis may process account identity, application metadata, security events, audit details, and operator actions when those workflows are enabled."],
      ["Purpose", "The stated product purpose is to enforce AI security controls, investigate alerts, operate the service, and produce authorized evidence exports."],
      ["Review required", "Business ownership, legal basis, international transfers, retention, deletion, rights requests, subprocessors, and contact details must be completed before publication."],
    ],
  },
  "/terms": {
    eyebrow: "Trust / terms draft",
    title: "Terms of service — draft for legal review.",
    intro: "This is a product-language placeholder and is not binding terms. It intentionally omits governing law, contracting entity, SLA, fees, warranties, and liability language pending legal review.",
    sections: [
      ["Product boundary", "GuardAxis provides security controls and operational records; it does not replace an application owner’s security, privacy, or compliance responsibilities."],
      ["Safe use", "Customers must not use the service to process data or perform actions they are not authorized to handle, and must protect their credentials and signing authority."],
      ["Approval", "The final terms must be reviewed and approved by the responsible business and legal owners before this route is presented as a contract."],
    ],
  },
  "/acceptable-use": {
    eyebrow: "Trust / acceptable use draft",
    title: "Acceptable use — draft for legal review.",
    intro: "GuardAxis should not be used to bypass access controls, interfere with other systems, expose secrets, or process data without the required authority. Final policy language is pending review.",
    sections: [
      ["Prohibited behavior", "Do not use GuardAxis to facilitate credential theft, destructive commands, unauthorized surveillance, abuse of third-party systems, or evasion of security controls."],
      ["Responsible operation", "Configure scoped identities, protect API keys, review policy changes, and investigate alerts rather than treating a model decision as a substitute for human accountability."],
      ["Review required", "Enforcement, reporting, suspension, and contact procedures need an approved owner and legal review before publication."],
    ],
  },
  "/licensing": {
    eyebrow: "Trust / licensing",
    title: "Proprietary product. Auditable dependencies.",
    intro: "GuardAxis keeps its proprietary root license. Python packages, JavaScript packages, and Rust crates retain their own licenses; the dependency inventory is a release requirement, not an assumption.",
    sections: [
      ["GuardAxis", "The root LICENSE remains authoritative and is not replaced by an open-source license in this product transformation."],
      ["Third party", "Dependency names, versions, and license identifiers must be generated and reviewed for each release across Python, JavaScript, and Rust."],
      ["No certification claim", "A dependency inventory is not a security certification, compliance attestation, or warranty about the whole product."],
    ],
  },
};

const NAVIGATION = [["Product", "/product"], ["Platform", "/platform"], ["Developers", "/developers"], ["Docs", "/docs"]];

function ArchitectureDiagram() {
  return <div className="public-architecture" aria-label="GuardAxis architecture diagram"><div className="architecture-node"><span>01 / Application</span><strong>AI app</strong><small>Prompts · tools · output</small></div><div className="architecture-arrow">inspect →</div><div className="architecture-node"><span>02 / Local plane</span><strong>Rust core</strong><small>Policy · authorization · evidence</small></div><div className="architecture-arrow">events →</div><div className="architecture-node"><span>03 / Central plane</span><strong>GuardAxis platform</strong><small>Alerts · audit · operations</small></div></div>;
}

export function isPublicPath(path) { return Boolean(PUBLIC_PAGES[path]); }

export default function PublicPage({ path, onNavigate }) {
  const page = PUBLIC_PAGES[path] || PUBLIC_PAGES["/product"];
  return <main className="public-page">
    <nav className="public-nav" aria-label="GuardAxis public navigation"><button type="button" className="public-brand" onClick={() => onNavigate("/")}><span className="security-mark" aria-hidden="true"><span /><span /><span /></span><span><strong>GuardAxis</strong><small>AI security operations</small></span></button><div className="public-nav-links">{NAVIGATION.map(([label, href]) => <button type="button" key={href} className={path === href ? "active" : ""} onClick={() => onNavigate(href)}>{label}</button>)}</div><div className="public-nav-actions"><button type="button" className="public-text-link" onClick={() => onNavigate("/demo")}>Try demo</button><button type="button" className="public-signin" onClick={() => onNavigate("/sign-in")}>Sign in <span aria-hidden="true">↗</span></button></div></nav>
    <section className="public-hero"><div><p className="eyebrow">{page.eyebrow}</p><h1>{page.title}</h1><p>{page.intro}</p></div>{page.diagram ? <ArchitectureDiagram /> : <div className="public-index"><span>GuardAxis / product surface</span><strong>{String(Object.keys(PUBLIC_PAGES).indexOf(path) + 1).padStart(2, "0")}</strong><small>Current implementation and explicit boundaries.</small></div>}</section>
    {page.code && <pre className="public-code"><code>{page.code}</code></pre>}
    <section className="public-sections">{page.sections.map(([label, copy], index) => <article key={label}><span>{String(index + 1).padStart(2, "0")} / {label}</span><h2>{copy.split(".")[0]}.</h2><p>{copy}</p></article>)}</section>
    <section className="public-next"><div><p className="eyebrow">Continue through the product</p><h2>See the control loop in action.</h2></div><button type="button" className="primary-action" onClick={() => onNavigate("/demo")}>Open the middleware demo <span aria-hidden="true">↗</span></button></section>
    <footer className="public-footer"><button type="button" className="public-brand" onClick={() => onNavigate("/")}><span className="security-mark" aria-hidden="true"><span /><span /><span /></span><span><strong>GuardAxis</strong><small>Security control plane</small></span></button><div><button type="button" onClick={() => onNavigate("/privacy")}>Privacy</button><button type="button" onClick={() => onNavigate("/terms")}>Terms</button><button type="button" onClick={() => onNavigate("/acceptable-use")}>Acceptable use</button><button type="button" onClick={() => onNavigate("/licensing")}>Licensing</button></div><span>© 2026 GuardAxis · Draft claims require review.</span></footer>
  </main>;
}

