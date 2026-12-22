const STATUS_OPTIONS = ["Open", "In Progress", "Resolved", "Closed"];

export function formatAge(value, nowMs = Date.now()) {
  if (!value) return "-";
  const deltaMs = nowMs - new Date(value).getTime();
  if (Number.isNaN(deltaMs)) return "-";
  const days = Math.floor(deltaMs / (1000 * 60 * 60 * 24));
  if (days <= 0) return "Today";
  return `${days}d`;
}

export function formatDate(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleDateString();
}

export function parseRange(range, now = new Date()) {
  if (range === "Month to date") return new Date(now.getFullYear(), now.getMonth(), 1);
  if (range === "Quarter to date") {
    const quarterStartMonth = Math.floor(now.getMonth() / 3) * 3;
    return new Date(now.getFullYear(), quarterStartMonth, 1);
  }
  const match = range?.match(/Last\s+(\d+)\s+days/i);
  if (!match) return null;
  const start = new Date(now);
  start.setDate(start.getDate() - Number(match[1]));
  return start;
}

export function parseDueHorizon(range, now = new Date()) {
  if (range === "Month to date") return new Date(now.getFullYear(), now.getMonth() + 1, 0);
  if (range === "Quarter to date") {
    const quarterStartMonth = Math.floor(now.getMonth() / 3) * 3;
    return new Date(now.getFullYear(), quarterStartMonth + 3, 0);
  }
  const match = range?.match(/Last\s+(\d+)\s+days/i);
  if (!match) return null;
  const end = new Date(now);
  end.setDate(end.getDate() + Number(match[1]));
  return end;
}

export function filterByRange(items, range, field) {
  const start = parseRange(range);
  if (!start) return items;
  return (items || []).filter((item) => {
    const value = item?.[field];
    if (!value) return false;
    const date = new Date(value);
    return !Number.isNaN(date.getTime()) && date >= start;
  });
}

export function parseFilterList(filter, options = STATUS_OPTIONS) {
  if (!filter || filter === "All") return [];
  return filter.split(/[,/]/).map((entry) => entry.trim()).filter((entry) => options.includes(entry));
}

/** "CVE-2026-1234 on web-01": what a finding is, in one line. */
export function findingLabel(finding) {
  const v = finding?.vulnerability || {};
  const what = v.cve_id || v.title || `Finding #${finding?.id ?? "?"}`;
  return finding?.system?.name ? `${what} on ${finding.system.name}` : what;
}

/** Compare current exposure, keeping renames in the same series and equally named products apart. */
export function riskSeries(items, latestBucket) {
  const groups = new Map();
  for (const item of items) {
    const key = `${item.product_id}/${item.product_version_id}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(item);
  }
  return [...groups.values()].map((rows) => {
    rows.sort((a, b) => a.bucket.localeCompare(b.bucket));
    const last = rows.at(-1);
    return {
      name: `${last.product_name} ${last.product_version}`,
      items: rows,
      last,
      score: last.bucket === latestBucket ? last.weighted_risk_score : -1,
    };
  }).sort((a, b) => b.score - a.score);
}
