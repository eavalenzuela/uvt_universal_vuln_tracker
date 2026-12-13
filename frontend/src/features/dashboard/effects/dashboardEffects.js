import { getRiskTrends } from "../../../api/reports.js";

export async function loadRiskTrendData(widgetSettings) {
  const range = widgetSettings.range || "Last 30 days";
  const productFilter = (widgetSettings.productFilter || "").trim();
  return getRiskTrends({ range, bucket: widgetSettings.grouping || "week", product_ids: productFilter || undefined });
}
