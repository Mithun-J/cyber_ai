/* Helper functions for dashboard model scorecards, confusion matrices, and scan history */

const HISTORY_KEY = "cybershield_scan_history_v1";

function makeElement(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

// Save up to 50 recent scan summaries inside browser localStorage
window.CyberHistory = {
  load() {
    try {
      const savedText = localStorage.getItem(HISTORY_KEY);
      const list = savedText ? JSON.parse(savedText) : [];
      return Array.isArray(list) ? list : [];
    } catch {
      return [];
    }
  },
  add(entry) {
    try {
      const list = this.load();
      list.unshift({
        id: Date.now() + "-" + Math.random().toString(16).slice(2, 6),
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
        type: entry.type,
        target: String(entry.target || "").slice(0, 120),
        prediction: entry.prediction,
        risk_tier: entry.risk_tier,
        prob: Number(entry.prob || 0),
        provider: entry.provider || "Rule Guardian",
      });
      localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 50)));
    } catch {
      // Ignore storage errors
    }
  },
  clear() {
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore storage errors
    }
  },
};

// Render one model scorecard with accuracy bar and four key scores
window.renderModelScorecard = function renderModelScorecard(container, groupName, model, subtitle, tone = "accent") {
  const card = makeElement("section", `panel-card score-card tone-${tone}`);

  if (!model) {
    card.appendChild(makeElement("h3", "", groupName));
    card.appendChild(makeElement("p", "table-sub", "No active model record found."));
    container.replaceChildren(card);
    return;
  }

  const accuracy = Math.max(0, Math.min(100, Number(model.accuracy || 0) * 100));

  const header = makeElement("div", "score-head");
  const titleBox = makeElement("div");
  titleBox.appendChild(makeElement("h3", "", `${groupName} · ${model.model || "Model"}`));
  titleBox.appendChild(makeElement("p", "table-sub", subtitle));
  header.appendChild(titleBox);
  header.appendChild(makeElement("div", "score-hero mono", accuracy.toFixed(2) + "%"));
  card.appendChild(header);

  const track = makeElement("div", "score-track");
  const fill = makeElement("div", "score-fill");
  track.appendChild(fill);
  card.appendChild(track);

  const metricsGrid = makeElement("div", "score-metrics");
  const rows = [
    ["Precision", Number(model.precision || 0) * 100],
    ["Recall", Number(model.recall || 0) * 100],
    ["F1 Score", Number(model.f1 || 0) * 100],
    ["ROC-AUC", Number(model.roc_auc || 0) * 100],
  ];

  rows.forEach(([label, value]) => {
    const box = makeElement("div", "score-metric");
    box.appendChild(makeElement("span", "score-label", label));
    box.appendChild(makeElement("strong", "mono", value.toFixed(2) + "%"));
    metricsGrid.appendChild(box);
  });

  card.appendChild(metricsGrid);
  container.replaceChildren(card);

  requestAnimationFrame(() => {
    fill.style.transform = `scaleX(${(accuracy / 100).toFixed(4)})`;
  });
};

// Render a 2x2 confusion matrix (green = correct predictions, amber = mistakes)
window.renderConfusionMatrix = function renderConfusionMatrix(container, matrix, safeLabel, phishLabel) {
  if (!Array.isArray(matrix) || matrix.length !== 2) {
    container.replaceChildren(makeElement("p", "table-sub", "No confusion matrix data."));
    return;
  }

  const tn = Number(matrix[0][0]) || 0;
  const fp = Number(matrix[0][1]) || 0;
  const fn = Number(matrix[1][0]) || 0;
  const tp = Number(matrix[1][1]) || 0;
  const total = Math.max(tn + fp + fn + tp, 1);

  const grid = makeElement("div", "cm-grid");
  grid.appendChild(makeElement("div", "cm-corner", "Act \\ Pred"));
  grid.appendChild(makeElement("div", "cm-axis", safeLabel));
  grid.appendChild(makeElement("div", "cm-axis", phishLabel));

  function makeCell(count, shortTag, styleKind) {
    const cell = makeElement("div", `cm-cell cm-${styleKind}`);
    const share = ((count / total) * 100).toFixed(2);
    cell.appendChild(makeElement("div", "cm-num mono", count.toLocaleString()));
    cell.appendChild(makeElement("div", "cm-sub mono", `${share}% · ${shortTag}`));
    return cell;
  }

  grid.appendChild(makeElement("div", "cm-axis", safeLabel));
  grid.appendChild(makeCell(tn, "TN", "good"));
  grid.appendChild(makeCell(fp, "FP", fp === 0 ? "zero" : "warn"));

  grid.appendChild(makeElement("div", "cm-axis", phishLabel));
  grid.appendChild(makeCell(fn, "FN", fn === 0 ? "zero" : "warn"));
  grid.appendChild(makeCell(tp, "TP", "good"));

  container.replaceChildren(grid);
};
