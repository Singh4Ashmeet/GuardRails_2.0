export function formatTimestamp(value) {
  if (!value) {
    return "n/a";
  }
  return new Date(value).toLocaleString();
}

export function riskColor(score) {
  if (score >= 80) {
    return "text-red-400 border-red-500/40 bg-red-500/10";
  }
  if (score >= 50) {
    return "text-orange-300 border-orange-500/40 bg-orange-500/10";
  }
  return "text-emerald-300 border-emerald-500/40 bg-emerald-500/10";
}

export function verdictBadge(verdict) {
  if (verdict === "BLOCK") {
    return "bg-red-500/15 text-red-200";
  }
  if (verdict === "ESCALATE") {
    return "bg-orange-500/15 text-orange-100";
  }
  return "bg-emerald-500/15 text-emerald-100";
}

export function shortText(value, length = 96) {
  if (!value) {
    return "";
  }
  return value.length > length ? `${value.slice(0, length)}...` : value;
}
