export default function AssignmentQueue({ assignments, onSelect }) {
  return (
    <section className="panel p-5">
      <p className="text-xs uppercase tracking-[0.22em] text-slate-400">My Queue</p>
      <div className="mt-4 space-y-3">
        {assignments?.map((item) => (
          <button
            type="button"
            key={item.assignment_id || item.audit_id}
            onClick={() => onSelect(item)}
            className="focus-ring w-full rounded-3xl border border-white/10 bg-white/5 p-4 text-left"
          >
            <p className="font-semibold text-white">{item.conv_id}</p>
            <p className="mt-1 text-sm text-slate-300">
              {item.attack_stage} | Risk {item.conversation_risk_score || Math.round(item.score || 0)}
            </p>
            {(item.taxonomy_categories || []).length > 0 && (
              <div className="mt-2 flex flex-wrap gap-2">
                {item.taxonomy_categories.slice(0, 2).map((category) => (
                  <span
                    key={category}
                    className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-1 text-[10px] uppercase tracking-[0.14em] text-sky-100"
                  >
                    {category.replaceAll("_", " ")}
                  </span>
                ))}
              </div>
            )}
          </button>
        ))}
        {!assignments?.length && <p className="text-sm text-slate-400">No assignments yet.</p>}
      </div>
    </section>
  );
}
