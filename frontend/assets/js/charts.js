/* SVG gauges, Top 3 comparison bars, tuning cards, confusion matrix, and local history */

const SVG_NS = "http://www.w3.org/2000/svg";
const HISTORY_KEY = "cybershield_scan_history_v1";

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== null) node.textContent = String(text);
  return node;
}

function domEl(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null) node.textContent = String(text);
  return node;
}

/* Return strictly the Top 3 models sorted by accuracy (tie-break: F1) */
window.topThreeModels = function topThreeModels(models, metricKey = "accuracy") {
  const list = Array.isArray(models) ? models.slice() : [];
  list.sort((a, b) => {
    const primary = Number(b[metricKey] || 0) - Number(a[metricKey] || 0);
    if (primary !== 0) return primary;
    return Number(b.f1 || 0) - Number(a.f1 || 0);
  });
  return list.slice(0, 3);
};

window.CyberHistory = {
  load() {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  },
  add(entry) {
    try {
      const items = this.load();
      items.unshift({
        id: Date.now() + "-" + Math.random().toString(16).slice(2, 6),
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
        type: entry.type,
        target: String(entry.target || "").slice(0, 120),
        prediction: entry.prediction,
        risk_tier: entry.risk_tier,
        prob: Number(entry.prob || 0),
        provider: entry.provider || "Rule Guardian",
      });
      localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 50)));
    } catch {
      // Ignore storage errors
    }
  },
  clear() {
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore
    }
  },
};

/* Theme-aware SVG Ring Gauge */
window.renderDonutGauge = function renderDonutGauge(container, pct, title, subtitle, tone = "accent") {
  const safePct = Math.max(0, Math.min(100, Number(pct) || 0));
  const r = 38;
  const c = 2 * Math.PI * r;
  const classMap = {
    accent: "arc-accent",
    cyan: "arc-accent",
    safe: "arc-safe",
    ink: "arc-muted",
    amber: "arc-warn",
    crimson: "arc-danger",
  };

  const wrap = domEl("div", "gauge-card");
  const svg = svgEl("svg", {
    viewBox: "0 0 96 96",
    class: "gauge-svg",
    role: "img",
    "aria-label": `${title}: ${safePct.toFixed(2)}%`,
  });

  svg.appendChild(svgEl("circle", { cx: 48, cy: 48, r, fill: "none", class: "gauge-track", "stroke-width": 5.5 }));
  const arc = svgEl("circle", {
    cx: 48,
    cy: 48,
    r,
    fill: "none",
    "stroke-width": 5.5,
    "stroke-dasharray": c.toFixed(2),
    "stroke-dashoffset": c.toFixed(2),
    transform: "rotate(-90 48 48)",
    class: `gauge-arc ${classMap[tone] || "arc-accent"}`,
  });
  svg.appendChild(arc);

  svg.appendChild(
    svgEl("text", { x: 48, y: 47, "text-anchor": "middle", class: "gauge-num" }, safePct.toFixed(safePct % 1 === 0 ? 0 : 2) + "%")
  );
  svg.appendChild(svgEl("text", { x: 48, y: 61, "text-anchor": "middle", class: "gauge-tag" }, tone === "crimson" ? "RISK" : "RATE"));

  const meta = domEl("div", "gauge-meta");
  meta.appendChild(domEl("div", "gauge-title", title));
  meta.appendChild(domEl("div", "gauge-sub", subtitle));

  wrap.appendChild(svg);
  wrap.appendChild(meta);
  container.replaceChildren(wrap);

  requestAnimationFrame(() => {
    arc.setAttribute("stroke-dashoffset", (c * (1 - safePct / 100)).toFixed(2));
  });
};

/* Top-3 GPU-composited scaleX comparison bars */
window.renderModelBarChart = function renderModelBarChart(container, models, bestName, metricKey = "accuracy") {
  const wrap = domEl("div", "bar-chart");
  const top3 = window.topThreeModels(models, metricKey);
  if (!top3.length) {
    container.replaceChildren(domEl("p", "table-sub", "No model data available."));
    return;
  }

  const values = top3.map((m) => Number(m[metricKey] || 0) * 100);
  const minRaw = Math.min(...values);
  const floor = minRaw > 99 ? 99.9 : minRaw > 96 ? 95 : minRaw > 85 ? 80 : 0;
  const span = Math.max(100 - floor, 0.1);

  top3.forEach((m, i) => {
    const pct = Number(m[metricKey] || 0) * 100;
    const isBest = m.model === bestName || i === 0;
    const ratio = Math.max(0.08, Math.min(1, (pct - floor) / span));

    const row = domEl("div", isBest ? "bar-row is-best" : "bar-row");
    const head = domEl("div", "bar-row-head");
    const nameSpan = domEl("span", "bar-name", `#${i + 1} ${m.model}`);
    if (m.model === bestName) {
      nameSpan.appendChild(domEl("span", "best-mark", "BEST"));
    }
    head.appendChild(nameSpan);
    head.appendChild(domEl("span", "bar-val mono", pct.toFixed(2) + "%"));

    const track = domEl("div", "bar-track");
    const fill = domEl("div", "bar-fill");
    fill.dataset.scale = ratio.toFixed(4);
    track.appendChild(fill);

    row.appendChild(head);
    row.appendChild(track);
    row.appendChild(
      domEl(
        "div",
        "bar-meta mono",
        `Acc ${(m.accuracy * 100).toFixed(2)}%  Prec ${(m.precision * 100).toFixed(2)}%  Rec ${(m.recall * 100).toFixed(2)}%  F1 ${(m.f1 * 100).toFixed(2)}%  AUC ${(m.roc_auc * 100).toFixed(2)}%`
      )
    );
    wrap.appendChild(row);
  });

  if (floor > 0) {
    wrap.appendChild(domEl("p", "axis-note mono", `Showing Top 3 models · Axis zoomed ${floor.toFixed(1)}%–100.0%`));
  }

  container.replaceChildren(wrap);
  requestAnimationFrame(() => {
    wrap.querySelectorAll(".bar-fill").forEach((el) => {
      el.style.transform = `scaleX(${el.dataset.scale})`;
    });
  });
};

/* Theme-aware 2x2 Confusion Matrix */
window.renderConfusionMatrix = function renderConfusionMatrix(container, cm, negLabel, posLabel) {
  if (!Array.isArray(cm) || cm.length !== 2) {
    container.replaceChildren(domEl("p", "table-sub", "No confusion matrix data."));
    return;
  }
  const tn = Number(cm[0][0]) || 0;
  const fp = Number(cm[0][1]) || 0;
  const fn = Number(cm[1][0]) || 0;
  const tp = Number(cm[1][1]) || 0;
  const total = Math.max(tn + fp + fn + tp, 1);

  const grid = domEl("div", "cm-grid");
  grid.appendChild(domEl("div", "cm-corner", "Act \\ Pred"));
  grid.appendChild(domEl("div", "cm-axis", negLabel));
  grid.appendChild(domEl("div", "cm-axis", posLabel));

  function cell(val, label, kind) {
    const box = domEl("div", `cm-cell cm-${kind}`);
    box.appendChild(domEl("div", "cm-num mono", val.toLocaleString()));
    box.appendChild(domEl("div", "cm-sub mono", `${((val / total) * 100).toFixed(2)}% · ${label}`));
    return box;
  }

  grid.appendChild(domEl("div", "cm-axis", negLabel));
  grid.appendChild(cell(tn, "TN", "good"));
  grid.appendChild(cell(fp, "FP", fp === 0 ? "zero" : "warn"));

  grid.appendChild(domEl("div", "cm-axis", posLabel));
  grid.appendChild(cell(fn, "FN", fn === 0 ? "zero" : "warn"));
  grid.appendChild(cell(tp, "TP", "good"));

  container.replaceChildren(grid);
};

/* Before vs. After GridSearchCV paired bars */
window.renderTuningCard = function renderTuningCard(container, title, tuning) {
  const card = domEl("div", "panel-card");
  card.appendChild(domEl("h3", "", title));
  if (!tuning || !tuning.before_tuning || !tuning.after_tuning) {
    card.appendChild(domEl("p", "table-sub", "No tuning record found."));
    container.replaceChildren(card);
    return;
  }

  const paramsText = Object.entries(tuning.best_params || {})
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  card.appendChild(domEl("p", "table-sub mono", `${paramsText} · ${tuning.elapsed_seconds}s`));

  const metrics = [
    ["Accuracy", tuning.before_tuning.accuracy * 100, tuning.after_tuning.accuracy * 100],
    ["F1-Score", tuning.before_tuning.f1 * 100, tuning.after_tuning.f1 * 100],
    ["ROC-AUC", tuning.before_tuning.roc_auc * 100, tuning.after_tuning.roc_auc * 100],
  ];

  const list = domEl("div", "tune-list");
  metrics.forEach(([name, before, after]) => {
    const row = domEl("div", "tune-row");
    const delta = after - before;
    const deltaStr = delta > 0 ? `+${delta.toFixed(2)}%` : `${delta.toFixed(2)}%`;

    const head = domEl("div", "bar-row-head");
    head.appendChild(domEl("span", "bar-name", name));
    head.appendChild(
      domEl("span", "mono tune-delta " + (delta > 0 ? "up" : "flat"), `${before.toFixed(2)}% → ${after.toFixed(2)}% (${deltaStr})`)
    );
    row.appendChild(head);

    const bars = domEl("div", "tune-bars");
    const b1 = domEl("div", "tune-bar before");
    b1.style.transform = `scaleX(${Math.max(0.05, before / 100).toFixed(4)})`;
    const b2 = domEl("div", "tune-bar after");
    b2.style.transform = `scaleX(${Math.max(0.05, after / 100).toFixed(4)})`;
    bars.appendChild(b1);
    bars.appendChild(b2);
    row.appendChild(bars);
    list.appendChild(row);
  });

  const legend = domEl("div", "chart-legend");
  const l1 = domEl("span", "legend-item");
  l1.appendChild(domEl("span", "legend-dot before"));
  l1.appendChild(document.createTextNode("Fixed baseline"));
  const l2 = domEl("span", "legend-item");
  l2.appendChild(domEl("span", "legend-dot after"));
  l2.appendChild(document.createTextNode("GridSearchCV tuned"));
  legend.appendChild(l1);
  legend.appendChild(l2);

  card.appendChild(list);
  card.appendChild(legend);
  container.replaceChildren(card);
};
