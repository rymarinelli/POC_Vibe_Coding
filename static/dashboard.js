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

function renderEvents(events = []) {
  eventListEl.textContent = "";
  if (!events.length) {
    const emptyMessage = document.createElement("p");
    emptyMessage.textContent = "No events recorded.";
    eventListEl.appendChild(emptyMessage);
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
  insightListEl.textContent = "";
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
  } catch (error) {
    updatedEl.textContent = `Failed to load metrics: ${error.message}`;
    eventListEl.textContent = "";
    const errorMessage = document.createElement("p");
    errorMessage.textContent = "Unable to fetch events.";
    eventListEl.appendChild(errorMessage);
    insightListEl.textContent = "";
  }
}

loadMetrics();
setInterval(loadMetrics, 30000);
