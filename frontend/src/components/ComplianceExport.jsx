import { useState } from "react";

import { downloadFile } from "../services/api";

export default function ComplianceExport({ selectedConversation }) {
  const [loading, setLoading] = useState(false);

  async function downloadAuditReport() {
    setLoading(true);
    try {
      await downloadFile("/admin/export/audit-report", "guardaxis-audit-report.pdf");
    } finally {
      setLoading(false);
    }
  }

  async function downloadEvidence() {
    if (!selectedConversation) {
      return;
    }
    setLoading(true);
    try {
      await downloadFile(
        `/admin/export/evidence/${selectedConversation.conv_id}`,
        `${selectedConversation.conv_id}-evidence.zip.sealed.json`
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="panel p-5">
      <p className="text-xs uppercase tracking-[0.22em] text-slate-400">Compliance Exports</p>
      <div className="mt-4 grid gap-3">
        <button type="button" className="focus-ring rounded-2xl bg-blue-500 px-4 py-3 font-semibold text-white" onClick={downloadAuditReport}>
          {loading ? "Preparing..." : "Generate PDF Audit Report"}
        </button>
        <button
          type="button"
          className="focus-ring rounded-2xl border border-white/10 px-4 py-3 font-semibold text-slate-200"
          onClick={downloadEvidence}
          disabled={!selectedConversation}
        >
          Export Selected Evidence
        </button>
      </div>
    </section>
  );
}
