document.addEventListener("DOMContentLoaded", () => {
  const eventsCard = document.querySelector("[data-dashboard-refresh]");
  if (!eventsCard) return;

  const refreshEndpoint = eventsCard.dataset.dashboardRefresh;
  const refreshState = document.getElementById("dashboard-refresh-state");
  const refreshTime = document.getElementById("dashboard-refresh-time");
  const refreshError = document.getElementById("dashboard-refresh-error");
  const riskLevels = ["low", "medium", "high"];

  const setText = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.textContent = String(value);
  };

  const readableEvent = (value) =>
    String(value).replaceAll("_", " ").replace(/\b(sql|xss|csrf|url)\b/g, (word) => word.toUpperCase())
      .replace(/^\w/, (letter) => letter.toUpperCase());

  const renderEvents = (events) => {
    const tableBody = document.getElementById("recent-events");
    const emptyState = document.getElementById("events-empty");
    const table = tableBody?.closest(".table-wrap");
    if (!tableBody || !emptyState || !table) return;

    const fragment = document.createDocumentFragment();
    for (const event of events) {
      const row = document.createElement("tr");
      const eventCell = document.createElement("td");
      eventCell.className = "event-name";
      eventCell.textContent = readableEvent(event.event_type);

      const timeCell = document.createElement("td");
      timeCell.className = "event-time";
      timeCell.textContent = String(event.occurred_at).slice(0, 19).replace("T", " ");

      const riskCell = document.createElement("td");
      const riskBadge = document.createElement("span");
      const riskLevel = riskLevels.includes(event.risk_level) ? event.risk_level : "low";
      riskBadge.className = `badge badge-${riskLevel}`;
      riskBadge.textContent = riskLevel;
      riskCell.append(riskBadge);

      const reasonCell = document.createElement("td");
      reasonCell.className = "event-reason";
      reasonCell.textContent = event.detection_reason;

      const actionCell = document.createElement("td");
      const action = ["allowed", "blocked", "rejected"].includes(event.action_taken)
        ? event.action_taken
        : "unknown";
      actionCell.className = `action-label action-${action}`;
      actionCell.textContent = readableEvent(action);

      row.append(eventCell, timeCell, riskCell, reasonCell, actionCell);
      fragment.append(row);
    }

    tableBody.replaceChildren(fragment);
    table.hidden = events.length === 0;
    emptyState.hidden = events.length !== 0;
  };

  const chart = document.getElementById("activity-chart");
  const svgNode = (name, attributes, text) => {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const shortDate = (value) =>
    new Date(`${value}T00:00:00Z`).toLocaleDateString("en-GB", {
      day: "numeric", month: "short", timeZone: "UTC",
    });

  // A column with a rounded top and a square base.
  const column = (x, y, width, height, rounded) => {
    const r = rounded ? Math.min(4, height, width / 2) : 0;
    return `M${x} ${y + height}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + width - r}Q${x + width} ${y} ${x + width} ${y + r}V${y + height}Z`;
  };

  let activity = [];
  const drawActivity = () => {
    if (!chart || !activity.length) return;
    const width = Math.max(chart.clientWidth, 260);
    const height = 184;
    const plot = { left: 30, right: 0, top: 8, bottom: 26 };
    const innerHeight = height - plot.top - plot.bottom;
    const peak = Math.max(...activity.map((day) => day.high + day.medium));
    const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 5000].find((n) => n * 4 >= peak) ?? 10000;
    const top = Math.max(step * Math.ceil(peak / step), 4);
    const scale = (value) => (value / top) * innerHeight;
    const base = plot.top + innerHeight;
    const svg = svgNode("svg", {
      viewBox: `0 0 ${width} ${height}`, height, role: "group",
      "aria-label": "Refused requests per day for the last 14 days",
    });
    for (let value = 0; value <= top; value += step) {
      const y = base - scale(value);
      svg.append(svgNode("line", { class: "grid", x1: plot.left, x2: width, y1: y, y2: y }));
      svg.append(svgNode("text", { x: plot.left - 8, y: y + 4, "text-anchor": "end" }, value));
    }
    const band = (width - plot.left - plot.right) / activity.length;
    const bar = Math.min(24, band * 0.62);
    const every = band < 34 ? 4 : 2;
    activity.forEach((day, index) => {
      const x = plot.left + index * band;
      const left = x + (band - bar) / 2;
      const group = svgNode("g", {
        tabindex: 0, role: "img",
        "data-tip": `${shortDate(day.date)}\nHigh: ${day.high}\nMedium: ${day.medium}`,
        "aria-label": `${shortDate(day.date)}: ${day.high} high, ${day.medium} medium`,
      });
      group.append(svgNode("rect", { class: "hit", x, y: plot.top, width: band, height: innerHeight }));
      const high = scale(day.high);
      const medium = scale(day.medium);
      if (day.high) {
        group.append(svgNode("path", { class: "high", d: column(left, base - high, bar, high, !day.medium) }));
      }
      if (day.medium) {
        const gap = day.high ? 2 : 0;
        const size = Math.max(medium - gap, 1);
        group.append(svgNode("path", { class: "medium", d: column(left, base - high - gap - size, bar, size, true) }));
      }
      svg.append(group);
      if ((activity.length - 1 - index) % every === 0) {
        const last = index === activity.length - 1;
        svg.append(svgNode("text", { x: last ? width : x + band / 2, y: height - 6, "text-anchor": last ? "end" : "middle" }, shortDate(day.date)));
      }
    });
    const legend = document.createElement("div");
    legend.className = "legend";
    for (const level of ["high", "medium"]) {
      const item = document.createElement("span");
      const dot = document.createElement("i");
      dot.className = `dot dot-${level}`;
      item.append(dot, `${readableEvent(level)} risk`);
      legend.append(item);
    }
    const parts = [legend, svg];
    if (peak === 0) {
      const note = document.createElement("p");
      note.className = "muted";
      note.textContent = "Nothing was refused in this period.";
      parts.push(note);
    }
    chart.replaceChildren(...parts);
  };
  if (chart) {
    activity = JSON.parse(chart.dataset.activity);
    drawActivity();
    let drawnWidth = chart.clientWidth;
    new ResizeObserver(() => {
      if (chart.clientWidth !== drawnWidth) {
        drawnWidth = chart.clientWidth;
        drawActivity();
      }
    }).observe(chart);
  }

  const refreshDashboard = async () => {
    try {
      const response = await fetch(refreshEndpoint, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (!response.ok) {
        throw new Error(`Monitoring request returned HTTP ${response.status}.`);
      }
      const data = await response.json();
      if (
        !data ||
        !data.totals ||
        !data.risk_counts ||
        !Array.isArray(data.events) ||
        !["total", "suspicious", "blocked"].every(
          (key) => Number.isFinite(data.totals[key])
        )
      ) {
        throw new Error("Monitoring response has an invalid structure.");
      }

      setText("total-requests", data.totals.total);
      setText("suspicious-events", data.totals.suspicious);
      setText("blocked-requests", data.totals.blocked);
      const riskTotal = riskLevels.reduce(
        (sum, level) => sum + (Number(data.risk_counts[level]) || 0),
        0
      );
      for (const level of riskLevels) {
        const amount = Number(data.risk_counts[level]) || 0;
        setText(`risk-count-${level}`, amount);
        const bar = document.getElementById(`risk-bar-${level}`);
        if (bar) {
          bar.value = amount;
          bar.max = riskTotal || 1;
        }
      }

      // Do not redraw under the pointer or keyboard focus.
      if (Array.isArray(data.activity) && chart && !chart.matches(":hover, :focus-within")) {
        activity = data.activity;
        drawActivity();
      }
      renderEvents(data.events);
      setText("events-count", `${data.events.length} latest`);
      if (refreshState) refreshState.textContent = "Monitoring data refreshed from SQLite.";
      if (refreshTime) refreshTime.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      if (refreshError) refreshError.hidden = true;
    } catch (_error) {
      if (refreshState) refreshState.textContent = "Dashboard refresh failed.";
      if (refreshError) refreshError.hidden = false;
    }
  };

  void refreshDashboard();
  window.setInterval(refreshDashboard, 15000);
});
