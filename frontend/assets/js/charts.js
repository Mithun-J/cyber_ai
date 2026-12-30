/* Active model scorecards, 2x2 confusion matrix, and local browser scan history */

const HISTORY_KEY = "cybershield_scan_history_v1";

function domEl(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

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

/* Clean single-model scorecard: Accuracy headline + thin progress bar + 4 exact metrics */
window.renderModelScorecard = function renderModelScorecard(container, groupLabel, modelObj, subtitle, tone = "accent") {
  const card = domEl("section", `panel-card score-card tone-${tone}`);

  if (!modelObj) {
    card.appendChild(domEl("h3", "", groupLabel));
    card.appendChild(domEl("p", "table-sub", "No active model record found."));
    container.replaceChildren(card);
    return;
  }

  const head = domEl("div", "score-head");
  const titleWrap = domEl("div");
  titleWrap.appendChild(domEl("h3", "", `${groupLabel} · ${modelObj.model || "Model"}`));
  titleWrap.appendChild(domEl("p", "table-sub", subtitle));
  const accPct = Math.max(0, Math.min(100, Number(modelObj.accuracy || 0) * 100));
  const accVal = domEl("div", "score-hero mono", accPct.toFixed(2) + "%");
  head.appendChild(titleWrap);
  head.appendChild(accVal);
  card.appendChild(head);

  const track = domEl("div", "score-track");
  const fill = domEl("div", "score-fill");
  track.appendChild(fill);
  card.appendChild(track);

  const grid = domEl("div", "score-metrics");
  const pairs = [
    ["Precision", Number(modelObj.precision || 0) * 100],
    ["Recall", Number(modelObj.recall || 0) * 100],
    ["F1 Score", Number(modelObj.f1 || 0) * 100],
    ["ROC-AUC", Number(modelObj.roc_auc || 0) * 100],
  ];
  pairs.forEach(([label, val]) => {
    const cell = domEl("div", "score-metric");
    cell.appendChild(domEl("span", "score-label", label));
    cell.appendChild(domEl("strong", "mono", val.toFixed(2) + "%"));
    grid.appendChild(cell);
  });
  card.appendChild(grid);

  container.replaceChildren(card);
  requestAnimationFrame(() => {
    fill.style.transform = `scaleX(${(accPct / 100).toFixed(4)})`;
  });
};

/* Rounded 2x2 Confusion Matrix (emerald = correct predictions, amber = errors) */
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
