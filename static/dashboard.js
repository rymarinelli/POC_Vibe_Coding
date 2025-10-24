const requestsEl = document.getElementById("metric-requests");
const securedEl = document.getElementById("metric-secured");
const blockedEl = document.getElementById("metric-blocked");
const secureRateEl = document.getElementById("metric-secure-rate");
const blockRateEl = document.getElementById("metric-block-rate");
const latencyEl = document.getElementById("metric-latency");
const latencyFootnoteEl = document.getElementById("metric-latency-footnote");
const uptimeEl = document.getElementById("metric-uptime");
const uptimeBarFill = document.getElementById("uptime-bar-fill");
const updatedEl = document.getElementById("dashboard-updated");
const eventListEl = document.getElementById("event-list");
const insightListEl = document.getElementById("insight-list");
const dashboardUmlDiagram = document.getElementById("dashboard-uml-diagram");
const dashboardUmlEmpty = document.getElementById("dashboard-uml-empty");
const dashboardUmlDetails = document.getElementById("dashboard-uml-details");
const dashboardUmlTitle = document.getElementById("dashboard-uml-title");
const dashboardUmlRisk = document.getElementById("dashboard-uml-risk");
const dashboardUmlDescription = document.getElementById("dashboard-uml-description");
const dashboardUmlNotes = document.getElementById("dashboard-uml-notes");
const dashboardUmlInsights = document.getElementById("dashboard-uml-insights");
const dependencyContentEl = document.getElementById("dashboard-dependency-content");
const dependencyListEl = document.getElementById("dashboard-dependency-list");
const dependencyEmptyEl = document.getElementById("dashboard-dependency-empty");
const commitListEl = document.getElementById("dashboard-commit-list");
const commitEmptyEl = document.getElementById("dashboard-commit-empty");
const historyListEl = document.getElementById("dashboard-history-list");

const DASHBOARD_UML_COLUMNS = ["actor", "interface", "service", "data", "external"];
const DASHBOARD_UML_COLUMN_DETAILS = {
  actor: { label: "Actors" },
  interface: { label: "User Experience" },
  service: { label: "Services" },
  data: { label: "Data" },
  external: { label: "External Systems" },
};
let dashboardUmlModel = null;
let dashboardActiveNode = null;
const RISK_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

function formatPercent(value) {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—";
  }
  return (value * 100).toFixed(1);
}

function formatNumber(value) {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—";
  }
  return Number(value).toLocaleString();
}

function clearChildren(node) {
  if (!node) {
    return;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function normaliseRisk(value) {
  if (!value) {
    return "medium";
  }
  const lowered = String(value).toLowerCase();
  if (["low", "medium", "high", "critical"].includes(lowered)) {
    return lowered;
  }
  if (lowered === "moderate") {
    return "medium";
  }
  if (lowered === "blocker") {
    return "critical";
  }
  return "medium";
}

function renderEvents(events = []) {
  eventListEl.innerHTML = "";
  if (!events.length) {
    eventListEl.innerHTML = "<p>No events recorded.</p>";
    return;
  }

  events.forEach((event) => {
    const wrapper = document.createElement("div");
    wrapper.className = "event-item";

    const time = document.createElement("span");
    const timestamp = event.timestamp ? new Date(event.timestamp) : null;
    time.textContent = timestamp ? timestamp.toLocaleTimeString() : "—";

    const description = document.createElement("p");
    description.textContent = event.description || "Unknown event";
    description.style.margin = "0";

    const severity = document.createElement("span");
    const severityLevel = (event.severity || "info").toLowerCase();
    severity.className = `event-severity ${severityLevel}`;
    severity.textContent = severityLevel;

    wrapper.appendChild(time);
    wrapper.appendChild(description);
    wrapper.appendChild(severity);
    eventListEl.appendChild(wrapper);
  });
}

function renderInsights(insights = []) {
  insightListEl.innerHTML = "";
  if (!insights.length) {
    const empty = document.createElement("li");
    empty.textContent = "No insights available.";
    insightListEl.appendChild(empty);
    return;
  }

  insights.forEach((insight) => {
    const item = document.createElement("li");
    item.textContent = insight;
    insightListEl.appendChild(item);
  });
}

function renderDashboardDependencies(data) {
  if (!dependencyListEl || !dependencyEmptyEl) {
    return;
  }

  const dependencies = data && Array.isArray(data.items) ? data.items : [];
  clearChildren(dependencyListEl);
  if (!dependencies.length) {
    dependencyEmptyEl.classList.remove("hidden");
    if (dependencyContentEl) {
      dependencyContentEl.classList.add("hidden");
    }
    return;
  }

  dependencyEmptyEl.classList.add("hidden");
  if (dependencyContentEl) {
    dependencyContentEl.classList.remove("hidden");
  }

  dependencies.forEach((dependency) => {
    const card = document.createElement("li");
    card.className = `dependency-card risk-${normaliseRisk(dependency.risk)}`;

    const title = document.createElement("h3");
    title.textContent = dependency.name || "Dependency";
    card.appendChild(title);

    if (dependency.category) {
      const category = document.createElement("p");
      category.className = "dependency-category";
      category.textContent = dependency.category;
      card.appendChild(category);
    }

    if (dependency.description) {
      const description = document.createElement("p");
      description.className = "dependency-description";
      description.textContent = dependency.description;
      card.appendChild(description);
    }

    if (dependency.action) {
      const action = document.createElement("p");
      action.className = "dependency-action";
      action.textContent = dependency.action;
      card.appendChild(action);
    }

    dependencyListEl.appendChild(card);
  });
}

function renderDashboardCommits(commits) {
  if (!commitListEl || !commitEmptyEl) {
    return;
  }

  clearChildren(commitListEl);
  const items = Array.isArray(commits) ? commits : [];
  if (!items.length) {
    commitEmptyEl.classList.remove("hidden");
    return;
  }

  commitEmptyEl.classList.add("hidden");
  items.forEach((commit) => {
    const entry = document.createElement("li");
    entry.className = `commit-item risk-${normaliseRisk(commit.risk)}`;

    const title = document.createElement("h4");
    title.textContent = commit.title || commit.id || "Commit";
    entry.appendChild(title);

    if (commit.summary) {
      const summary = document.createElement("p");
      summary.textContent = commit.summary;
      entry.appendChild(summary);
    }

    if (commit.timestamp) {
      const timestamp = document.createElement("span");
      timestamp.className = "commit-timestamp";
      const parsed = new Date(commit.timestamp);
      timestamp.textContent = Number.isNaN(parsed.valueOf())
        ? commit.timestamp
        : parsed.toLocaleString();
      entry.appendChild(timestamp);
    }

    commitListEl.appendChild(entry);
  });
}

function renderDashboardHistory(history) {
  if (!historyListEl) {
    return;
  }

  clearChildren(historyListEl);
  const entries = Array.isArray(history) ? history.slice(-10).reverse() : [];
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "history-item history-item--empty";
    item.textContent = "No prompt history captured yet.";
    historyListEl.appendChild(item);
    return;
  }

  entries.forEach((entry) => {
    const item = document.createElement("li");
    item.className = "history-item";

    const headline = document.createElement("p");
    headline.className = "history-headline";
    headline.textContent = entry.prompt || "Prompt";
    item.appendChild(headline);

    const meta = document.createElement("div");
    meta.className = "history-meta";

    const mode = document.createElement("span");
    mode.className = "history-tag";
    mode.textContent = entry.secure ? "Secure" : "Vulnerable";
    meta.appendChild(mode);

    if (entry.validation_mode) {
      const validation = document.createElement("span");
      validation.className = "history-tag";
      validation.textContent = entry.validation_mode;
      meta.appendChild(validation);
    }

    if (entry.timestamp) {
      const timestamp = document.createElement("span");
      timestamp.className = "history-timestamp";
      const parsed = new Date(entry.timestamp);
      timestamp.textContent = Number.isNaN(parsed.valueOf())
        ? entry.timestamp
        : parsed.toLocaleString();
      meta.appendChild(timestamp);
    }

    item.appendChild(meta);

    if (entry.summary) {
      const summary = document.createElement("p");
      summary.className = "history-summary";
      summary.textContent = entry.summary;
      item.appendChild(summary);
    }

    if (entry.sandbox_url) {
      const link = document.createElement("a");
      link.className = "history-link";
      link.href = entry.sandbox_url;
      link.target = "_blank";
      link.rel = "noopener";
      link.textContent = "Open sandbox";
      item.appendChild(link);
    }

    historyListEl.appendChild(item);
  });
}

function dashboardApplyHighlight(nodeId) {
  if (!dashboardUmlDiagram) {
    return;
  }
  const nodes = dashboardUmlDiagram.querySelectorAll(".uml-node");
  nodes.forEach((node) => {
    node.classList.toggle("active", Boolean(nodeId) && node.dataset.nodeId === nodeId);
  });
  const edges = dashboardUmlDiagram.querySelectorAll(".uml-edge");
  edges.forEach((edge) => {
    const connected =
      nodeId && (edge.dataset.source === nodeId || edge.dataset.target === nodeId);
    edge.classList.toggle("active", Boolean(connected));
    edge.setAttribute(
      "marker-end",
      connected ? "url(#uml-arrowhead-active)" : "url(#uml-arrowhead)",
    );
  });
}

function dashboardShowDetails(node) {
  if (!dashboardUmlDetails || !dashboardUmlTitle) {
    return;
  }

  if (!node) {
    dashboardUmlDetails.classList.add("hidden");
    return;
  }

  dashboardUmlDetails.classList.remove("hidden");
  dashboardUmlTitle.textContent = node.label || node.id;
  if (dashboardUmlRisk) {
    dashboardUmlRisk.textContent = `${(node.risk || "medium").toUpperCase()} risk`;
  }
  if (dashboardUmlDescription) {
    dashboardUmlDescription.textContent = node.description || "No description available.";
  }
  if (dashboardUmlNotes) {
    clearChildren(dashboardUmlNotes);
    const notes = Array.isArray(node.notes) ? node.notes : [];
    if (!notes.length) {
      const item = document.createElement("li");
      item.textContent = "No additional notes.";
      dashboardUmlNotes.appendChild(item);
    } else {
      notes.forEach((note) => {
        const item = document.createElement("li");
        item.textContent = note;
        dashboardUmlNotes.appendChild(item);
      });
    }
  }
}

function renderDashboardUml(model) {
  if (!dashboardUmlDiagram || !dashboardUmlEmpty) {
    return;
  }

  dashboardUmlModel = model;
  dashboardActiveNode = null;
  clearChildren(dashboardUmlDiagram);

  if (!model || !Array.isArray(model.nodes) || !model.nodes.length) {
    dashboardUmlEmpty.classList.remove("hidden");
    if (dashboardUmlDetails) {
      dashboardUmlDetails.classList.add("hidden");
    }
    if (dashboardUmlInsights) {
      clearChildren(dashboardUmlInsights);
    }
    return;
  }

  dashboardUmlEmpty.classList.add("hidden");

  const columns = new Map();
  model.nodes.forEach((node) => {
    const column = DASHBOARD_UML_COLUMNS.includes(node.type) ? node.type : "service";
    if (!columns.has(column)) {
      columns.set(column, []);
    }
    columns.get(column).push(node);
  });

  const activeColumns = DASHBOARD_UML_COLUMNS.filter((column) => columns.has(column));
  const columnCount = activeColumns.length || 1;
  const bounds = dashboardUmlDiagram.getBoundingClientRect();
  let width = Math.max(bounds.width || 720, 720);
  width = Math.max(width, columnCount * 240);
  const height = Math.max(bounds.height || 360, 360);
  dashboardUmlDiagram.setAttribute("viewBox", `0 0 ${width} ${height}`);

  const laneSpacing = width / columnCount;
  const laneLabelTop = 24;
  const laneLabelHeight = 34;
  const laneBodyTop = laneLabelTop + laneLabelHeight + 18;
  const laneBottomPadding = 56;
  const nodeAreaTop = laneBodyTop + 28;
  const nodeAreaBottom = 72;
  const nodeAreaHeight = Math.max(120, height - nodeAreaTop - nodeAreaBottom);

  const namespace = "http://www.w3.org/2000/svg";
  const defs = document.createElementNS(namespace, "defs");

  const arrowDefault = document.createElementNS(namespace, "marker");
  arrowDefault.setAttribute("id", "uml-arrowhead");
  arrowDefault.setAttribute("viewBox", "0 0 12 12");
  arrowDefault.setAttribute("refX", "10");
  arrowDefault.setAttribute("refY", "6");
  arrowDefault.setAttribute("markerWidth", "12");
  arrowDefault.setAttribute("markerHeight", "12");
  arrowDefault.setAttribute("orient", "auto");
  const arrowDefaultPath = document.createElementNS(namespace, "path");
  arrowDefaultPath.setAttribute("d", "M2 2 L10 6 L2 10 Z");
  arrowDefaultPath.setAttribute("class", "uml-arrowhead");
  arrowDefault.appendChild(arrowDefaultPath);
  defs.appendChild(arrowDefault);

  const arrowActive = document.createElementNS(namespace, "marker");
  arrowActive.setAttribute("id", "uml-arrowhead-active");
  arrowActive.setAttribute("viewBox", "0 0 12 12");
  arrowActive.setAttribute("refX", "10");
  arrowActive.setAttribute("refY", "6");
  arrowActive.setAttribute("markerWidth", "12");
  arrowActive.setAttribute("markerHeight", "12");
  arrowActive.setAttribute("orient", "auto");
  const arrowActivePath = document.createElementNS(namespace, "path");
  arrowActivePath.setAttribute("d", "M2 2 L10 6 L2 10 Z");
  arrowActivePath.setAttribute("class", "uml-arrowhead-active");
  arrowActive.appendChild(arrowActivePath);
  defs.appendChild(arrowActive);

  dashboardUmlDiagram.appendChild(defs);

  const lanesGroup = document.createElementNS(namespace, "g");
  lanesGroup.classList.add("uml-lanes");
  dashboardUmlDiagram.appendChild(lanesGroup);

  activeColumns.forEach((column, index) => {
    const columnNodes = columns.get(column) || [];
    const laneCentre = laneSpacing * index + laneSpacing / 2;
    const laneWidth = Math.max(180, Math.min(280, laneSpacing - 24));
    const laneRectHeight = Math.max(160, height - laneBodyTop - laneBottomPadding);

    const laneGroup = document.createElementNS(namespace, "g");
    laneGroup.classList.add("uml-lane");
    laneGroup.dataset.column = column;

    const laneRect = document.createElementNS(namespace, "rect");
    laneRect.classList.add("uml-lane-body");
    laneRect.setAttribute("x", laneCentre - laneWidth / 2);
    laneRect.setAttribute("y", laneBodyTop);
    laneRect.setAttribute("width", laneWidth);
    laneRect.setAttribute("height", laneRectHeight);
    laneRect.setAttribute("rx", "22");
    laneRect.setAttribute("ry", "22");
    laneGroup.appendChild(laneRect);

    const laneLine = document.createElementNS(namespace, "line");
    laneLine.classList.add("uml-lane-line");
    laneLine.setAttribute("x1", laneCentre);
    laneLine.setAttribute("x2", laneCentre);
    laneLine.setAttribute("y1", laneBodyTop);
    laneLine.setAttribute("y2", laneBodyTop + laneRectHeight);
    laneGroup.appendChild(laneLine);

    const labelBackground = document.createElementNS(namespace, "rect");
    labelBackground.classList.add("uml-lane-label-bg");
    labelBackground.setAttribute("x", laneCentre - laneWidth / 2);
    labelBackground.setAttribute("y", laneLabelTop);
    labelBackground.setAttribute("width", laneWidth);
    labelBackground.setAttribute("height", laneLabelHeight);
    labelBackground.setAttribute("rx", "14");
    labelBackground.setAttribute("ry", "14");
    laneGroup.appendChild(labelBackground);

    const label = document.createElementNS(namespace, "text");
    label.classList.add("uml-lane-label");
    const labelText =
      (DASHBOARD_UML_COLUMN_DETAILS[column] && DASHBOARD_UML_COLUMN_DETAILS[column].label) ||
      column.charAt(0).toUpperCase() + column.slice(1);
    label.textContent = labelText;
    label.setAttribute("x", laneCentre);
    label.setAttribute("y", laneLabelTop + laneLabelHeight / 2 + 2);
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("dominant-baseline", "middle");
    laneGroup.appendChild(label);

    lanesGroup.appendChild(laneGroup);

    const step = columnNodes.length ? nodeAreaHeight / (columnNodes.length + 1) : nodeAreaHeight / 2;
    columnNodes.forEach((node, position) => {
      const y = Math.round(nodeAreaTop + step * (position + 1));
      node.position = { x: Math.round(laneCentre), y };
    });
  });

  const nodeById = new Map(model.nodes.map((node) => [node.id, node]));

  if (Array.isArray(model.edges)) {
    model.edges.forEach((edge) => {
      const source = nodeById.get(edge.source);
      const target = nodeById.get(edge.target);
      if (!source || !target || !source.position || !target.position) {
        return;
      }
      const path = document.createElementNS(namespace, "path");
      const midX = (source.position.x + target.position.x) / 2;
      const d = `M${source.position.x} ${source.position.y} C ${midX} ${source.position.y}, ${midX} ${target.position.y}, ${target.position.x} ${target.position.y}`;
      path.setAttribute("d", d);
      path.classList.add("uml-edge");
      path.setAttribute("marker-end", "url(#uml-arrowhead)");
      path.dataset.source = source.id;
      path.dataset.target = target.id;
      dashboardUmlDiagram.appendChild(path);
    });
  }

  model.nodes.forEach((node) => {
    if (!node.position) {
      return;
    }
    const group = document.createElementNS(namespace, "g");
    group.classList.add("uml-node", `risk-${normaliseRisk(node.risk)}`);
    group.dataset.nodeId = node.id;
    group.setAttribute("transform", `translate(${node.position.x} ${node.position.y})`);
    group.setAttribute("tabindex", "0");

    const rect = document.createElementNS(namespace, "rect");
    group.appendChild(rect);

    const label = document.createElementNS(namespace, "text");
    label.textContent = node.label;
    label.setAttribute("y", "-6");
    group.appendChild(label);

    const riskLabel = document.createElementNS(namespace, "text");
    riskLabel.textContent = `${normaliseRisk(node.risk).toUpperCase()} risk`;
    riskLabel.setAttribute("y", "16");
    riskLabel.classList.add("uml-risk-label");
    group.appendChild(riskLabel);

    group.addEventListener("mouseenter", () => {
      dashboardApplyHighlight(node.id);
    });
    group.addEventListener("mouseleave", () => {
      dashboardApplyHighlight(dashboardActiveNode);
    });
    group.addEventListener("click", () => {
      dashboardActiveNode = node.id;
      dashboardApplyHighlight(node.id);
      dashboardShowDetails(node);
    });

    dashboardUmlDiagram.appendChild(group);
  });

  if (dashboardUmlInsights) {
    clearChildren(dashboardUmlInsights);
    const insights = Array.isArray(model.insights) ? model.insights.filter(Boolean) : [];
    if (!insights.length) {
      const item = document.createElement("li");
      item.className = "empty";
      item.textContent = "No elevated risks detected.";
      dashboardUmlInsights.appendChild(item);
    } else {
      insights.forEach((insight) => {
        const item = document.createElement("li");
        item.textContent = insight;
        dashboardUmlInsights.appendChild(item);
      });
    }
  }

  const sorted = [...model.nodes].sort(
    (a, b) => (RISK_RANK[normaliseRisk(b.risk)] || 0) - (RISK_RANK[normaliseRisk(a.risk)] || 0),
  );
  const initialNode = sorted[0];
  if (initialNode) {
    dashboardActiveNode = initialNode.id;
    dashboardApplyHighlight(initialNode.id);
    dashboardShowDetails(initialNode);
  } else {
    dashboardShowDetails(null);
  }
}

async function loadMetrics() {
  try {
    const response = await fetch("/api/metrics");
    if (!response.ok) {
      throw new Error(`Request failed with status ${response.status}`);
    }

    const data = await response.json();
    const totals = data.totals || {};
    const rates = data.rates || {};
    const latency = data.latency || {};

    requestsEl.textContent = formatNumber(totals.requests);
    securedEl.textContent = formatNumber(totals.secured);
    blockedEl.textContent = formatNumber(totals.blocked);

    secureRateEl.textContent = `Secure generation rate: ${formatPercent(
      rates.secure_percentage,
    )}%`;
    blockRateEl.textContent = `Block rate: ${formatPercent(rates.block_rate)}%`;

    latencyEl.textContent = `${formatNumber(latency.p50_ms)} ms`;
    latencyFootnoteEl.textContent = `p95 latency: ${formatNumber(latency.p95_ms)} ms`;

    const uptime = data.uptime_percentage ?? null;
    if (uptime !== null) {
      uptimeEl.textContent = `${uptime.toFixed(1)}%`;
      const bounded = Math.max(0, Math.min(100, uptime));
      uptimeBarFill.style.width = `${bounded}%`;
    } else {
      uptimeEl.textContent = "—";
      uptimeBarFill.style.width = "0%";
    }

    if (data.updated_at) {
      const updatedDate = new Date(data.updated_at);
      updatedEl.textContent = `Last updated: ${updatedDate.toLocaleString()}`;
    } else {
      updatedEl.textContent = "Last updated: —";
    }

    renderEvents(data.recent_events || []);
    renderInsights(data.insights || []);
    renderDashboardUml(data.architecture);
    renderDashboardDependencies(data.dependencies);
    renderDashboardCommits(data.commits);
    renderDashboardHistory(data.history);
  } catch (error) {
    updatedEl.textContent = `Failed to load metrics: ${error.message}`;
    eventListEl.innerHTML = "<p>Unable to fetch events.</p>";
    insightListEl.innerHTML = "";
    renderDashboardUml(null);
    renderDashboardDependencies(null);
    renderDashboardCommits(null);
    renderDashboardHistory(null);
  }
}

loadMetrics();
setInterval(loadMetrics, 30000);
