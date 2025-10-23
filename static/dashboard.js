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
const modeListEl = document.getElementById("mode-distribution");
const blockReasonListEl = document.getElementById("block-reasons");
const validationListEl = document.getElementById("validation-modes");
const timelineCanvas = document.getElementById("requests-chart");
const timelineFootnoteEl = document.getElementById("timeline-footnote");

let latestTimelineSeries = [];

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

function formatMillis(value) {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—";
  }
  return Math.round(Number(value)).toLocaleString();
}

function setListEmpty(element, message) {
  if (!element) {
    return;
  }
  element.innerHTML = "";
  const item = document.createElement("li");
  item.textContent = message;
  element.appendChild(item);
}

function createMetricListItem({ label, valueText, percentage = 0, progressClass = "" }) {
  const item = document.createElement("li");
  item.className = "metric-list-item";

  const header = document.createElement("div");
  header.className = "metric-list-item-header";

  const labelEl = document.createElement("span");
  labelEl.textContent = label;
  header.appendChild(labelEl);

  const valueEl = document.createElement("span");
  valueEl.textContent = valueText;
  header.appendChild(valueEl);

  item.appendChild(header);

  const progress = document.createElement("div");
  progress.className = "metric-progress";
  if (progressClass) {
    progress.classList.add(progressClass);
  }

  const fill = document.createElement("span");
  const boundedPercentage = Math.max(0, Math.min(1, Number(percentage) || 0));
  fill.style.width = `${Math.round(boundedPercentage * 100)}%`;
  progress.appendChild(fill);
  item.appendChild(progress);

  return item;
}

function renderModeSplit(modes = []) {
  if (!modeListEl) {
    return;
  }

  modeListEl.innerHTML = "";
  if (!modes.length) {
    setListEmpty(modeListEl, "No generations recorded yet.");
    return;
  }

  modes.forEach((mode) => {
    const percentage = mode.percentage ?? 0;
    const item = createMetricListItem({
      label: mode.label || mode.key || "Unknown",
      valueText: `${formatNumber(mode.count)} (${formatPercent(percentage)}%)`,
      percentage,
    });
    modeListEl.appendChild(item);
  });
}

function renderBlockReasons(reasons = []) {
  if (!blockReasonListEl) {
    return;
  }

  blockReasonListEl.innerHTML = "";
  if (!reasons.length) {
    setListEmpty(blockReasonListEl, "No blocks recorded.");
    return;
  }

  reasons.forEach((reason) => {
    const percentage = reason.percentage ?? 0;
    const item = createMetricListItem({
      label: reason.label || reason.reason || "Unknown",
      valueText: `${formatNumber(reason.count)} (${formatPercent(percentage)}%)`,
      percentage,
      progressClass: "critical",
    });
    blockReasonListEl.appendChild(item);
  });
}

function renderValidationModes(modes = []) {
  if (!validationListEl) {
    return;
  }

  validationListEl.innerHTML = "";
  if (!modes.length) {
    setListEmpty(validationListEl, "No validation requests yet.");
    return;
  }

  modes.forEach((mode) => {
    const percentage = mode.percentage ?? 0;
    const item = createMetricListItem({
      label: mode.label || mode.mode || "Unknown",
      valueText: `${formatNumber(mode.count)} (${formatPercent(percentage)}%)`,
      percentage,
      progressClass: mode.mode && mode.mode !== "none" ? "warning" : "",
    });
    validationListEl.appendChild(item);
  });
}

function renderEvents(events = []) {
  if (!eventListEl) {
    return;
  }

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
    time.textContent = timestamp
      ? timestamp.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
      : "—";

    const description = document.createElement("p");
    description.textContent = event.description || "Unknown event";
    description.style.margin = "0";

    const severity = document.createElement("span");
    const severityLevel = String(event.severity || "info").toLowerCase();
    severity.className = `event-severity ${severityLevel}`;
    severity.textContent = severityLevel;

    wrapper.appendChild(time);
    wrapper.appendChild(description);
    wrapper.appendChild(severity);

    if (event.details) {
      const details = document.createElement("span");
      details.className = "event-details";
      details.textContent = event.details;
      wrapper.appendChild(details);
    }

    eventListEl.appendChild(wrapper);
  });
}

function renderInsights(insights = []) {
  if (!insightListEl) {
    return;
  }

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

function renderTimeline(seriesInput = [], { message = "No request activity yet.", skipUpdate = false } = {}) {
  if (!timelineCanvas) {
    return;
  }

  let series = Array.isArray(seriesInput) ? seriesInput.slice(-60) : [];
  if (skipUpdate) {
    series = latestTimelineSeries.slice();
  } else {
    latestTimelineSeries = series.slice();
  }

  const ctx = timelineCanvas.getContext("2d");
  const rect = timelineCanvas.getBoundingClientRect();
  if (!rect.width || !rect.height) {
    return;
  }

  const dpr = window.devicePixelRatio || 1;
  if (timelineCanvas.width !== rect.width * dpr || timelineCanvas.height !== rect.height * dpr) {
    timelineCanvas.width = rect.width * dpr;
    timelineCanvas.height = rect.height * dpr;
  }

  ctx.save();
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, rect.width, rect.height);

  const padding = 24;
  const chartWidth = Math.max(rect.width - padding * 2, 1);
  const chartHeight = Math.max(rect.height - padding * 2, 1);

  const hasActivity =
    series.length &&
    series.some((point) => (point.requests || 0) > 0 || (point.blocked || 0) > 0);

  if (!hasActivity) {
    ctx.fillStyle = "rgba(226, 232, 240, 0.65)";
    ctx.font = "14px 'Inter', 'Segoe UI', system-ui, sans-serif";
    ctx.fillText(message, padding, rect.height / 2);
    ctx.restore();
    if (timelineFootnoteEl) {
      timelineFootnoteEl.textContent = message;
    }
    if (!skipUpdate) {
      latestTimelineSeries = [];
    }
    return;
  }

  const maxValue = series.reduce(
    (max, point) => Math.max(max, point.requests || 0, point.blocked || 0),
    0
  );
  const safeMax = maxValue || 1;

  ctx.strokeStyle = "rgba(148, 163, 184, 0.2)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  const horizontalLines = 4;
  for (let i = 0; i <= horizontalLines; i += 1) {
    const y = padding + (chartHeight * i) / horizontalLines;
    ctx.moveTo(padding, y);
    ctx.lineTo(padding + chartWidth, y);
  }
  ctx.stroke();

  const stepX = chartWidth / Math.max(series.length - 1, 1);
  const getX = (index) => padding + index * stepX;
  const getY = (value) => padding + chartHeight - (chartHeight * Math.max(value, 0)) / safeMax;

  const drawLine = (key, color, dash = []) => {
    ctx.beginPath();
    ctx.setLineDash(dash);
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.strokeStyle = color;
    series.forEach((point, index) => {
      const value = point[key] || 0;
      const x = getX(index);
      const y = getY(value);
      if (index === 0) {
        ctx.moveTo(x, y);
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();
    ctx.setLineDash([]);
  };

  drawLine("requests", "rgba(96, 165, 250, 0.9)");
  if (series.some((point) => (point.blocked || 0) > 0)) {
    drawLine("blocked", "rgba(248, 113, 113, 0.85)", [6, 4]);
  }

  const lastPoint = series[series.length - 1];
  if (timelineFootnoteEl) {
    const timestamp = lastPoint.timestamp ? new Date(lastPoint.timestamp) : null;
    const timeLabel = timestamp
      ? timestamp.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : "recent";
    timelineFootnoteEl.textContent = `Last minute (${timeLabel}): ${formatNumber(
      lastPoint.requests || 0
    )} request(s), ${formatNumber(lastPoint.blocked || 0)} blocked.`;
  }

  ctx.restore();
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

    if (requestsEl) {
      requestsEl.textContent = formatNumber(totals.requests);
    }
    if (securedEl) {
      securedEl.textContent = formatNumber(totals.secured);
    }
    if (blockedEl) {
      blockedEl.textContent = formatNumber(totals.blocked);
    }

    if (secureRateEl) {
      secureRateEl.textContent = `Secure generation rate: ${formatPercent(rates.secure_percentage)}%`;
    }
    if (blockRateEl) {
      blockRateEl.textContent = `Block rate: ${formatPercent(rates.block_rate)}%`;
    }

    const latencySamples = latency.sample_size || 0;
    if (latencySamples) {
      latencyEl.textContent = `${formatMillis(latency.p50_ms)} ms`;
      latencyFootnoteEl.textContent = `p95 latency: ${formatMillis(latency.p95_ms)} ms (avg: ${formatMillis(
        latency.average_ms
      )} ms across ${formatNumber(latencySamples)} run${latencySamples === 1 ? "" : "s"})`;
    } else {
      latencyEl.textContent = "— ms";
      latencyFootnoteEl.textContent = "No latency samples recorded yet.";
    }

    const uptime = data.uptime_percentage;
    if (uptime !== undefined && uptime !== null && !Number.isNaN(uptime)) {
      const bounded = Math.max(0, Math.min(100, uptime));
      uptimeEl.textContent = `${bounded.toFixed(1)}%`;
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
    renderModeSplit(data.mode_split || []);
    renderBlockReasons(data.block_reasons || []);
    renderValidationModes(data.validation_modes || []);

    const timeline = (data.timeseries && data.timeseries.per_minute) || [];
    renderTimeline(timeline);
  } catch (error) {
    updatedEl.textContent = `Failed to load metrics: ${error.message}`;
    if (requestsEl) {
      requestsEl.textContent = "—";
    }
    if (securedEl) {
      securedEl.textContent = "—";
    }
    if (blockedEl) {
      blockedEl.textContent = "—";
    }
    if (secureRateEl) {
      secureRateEl.textContent = "Secure generation rate: —%";
    }
    if (blockRateEl) {
      blockRateEl.textContent = "Block rate: —%";
    }
    latencyEl.textContent = "— ms";
    latencyFootnoteEl.textContent = "Latency metrics unavailable.";
    uptimeEl.textContent = "—";
    uptimeBarFill.style.width = "0%";
    eventListEl.innerHTML = "<p>Unable to fetch events.</p>";
    insightListEl.innerHTML = "";
    setListEmpty(modeListEl, "Mode split unavailable.");
    setListEmpty(blockReasonListEl, "Block reasons unavailable.");
    setListEmpty(validationListEl, "Validation data unavailable.");
    renderTimeline([], { message: "Timeline unavailable." });
  }
}

renderTimeline([], { message: "Awaiting data…" });
loadMetrics();
setInterval(loadMetrics, 30000);

window.addEventListener("resize", () => {
  renderTimeline([], { skipUpdate: true, message: timelineFootnoteEl ? timelineFootnoteEl.textContent : undefined });
});
