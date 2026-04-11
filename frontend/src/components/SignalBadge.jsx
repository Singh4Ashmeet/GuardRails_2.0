import clsx from "clsx";

export default function SignalBadge({ signalName, signalWeight = "medium", tooltip, onClick }) {
  const tone =
    signalWeight === "critical"
      ? "border-red-500/40 bg-red-500/15 text-red-100"
      : signalWeight === "high"
        ? "border-orange-500/40 bg-orange-500/15 text-orange-100"
        : "border-sky-500/30 bg-sky-500/10 text-sky-100";

  return (
    <button
      type="button"
      onClick={onClick}
      title={tooltip}
      className={clsx(
        "focus-ring rounded-full border px-3 py-1 text-xs font-semibold uppercase tracking-[0.18em]",
        tone
      )}
      aria-label={`Signal ${signalName}`}
    >
      {signalName.replaceAll("_", " ")}
    </button>
  );
}
