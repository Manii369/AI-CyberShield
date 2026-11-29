document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".flash").forEach((message) => {
    window.setTimeout(() => message.classList.add("flash-dismissed"), 5000);
  });

  const eventsCard = document.querySelector("[data-dashboard-refresh]");
  if (!eventsCard) return;

  const refreshEndpoint = eventsCard.dataset.dashboardRefresh;
  const refreshState = document.getElementById("dashboard-refresh-state");
  const refreshTime = document.getElementById("dashboard-refresh-time");
  const refreshError = document.getElementById("dashboard-refresh-error");
  const riskLevels = ["low", "medium", "high"];
  const sourceLabels = {
    flask_app: "Application demo",
    deterministic_rules: "Local deterministic rule",
    ml_advisory: "Test Lab advisory",
  };

  const setText = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.textContent = String(value);
  };

  const renderRiskDistribution = (riskCounts) => {
    const counts = Object.fromEntries(
      riskLevels.map((level) => {
        const amount = Number(riskCounts[level]);
        return [level, Number.isFinite(amount) ? Math.max(0, amount) : 0];
      }),
    );
    const total = riskLevels.reduce((sum, level) => sum + counts[level], 0);
    setText("risk-total", total);

    let offset = 0;
    for (const level of ["high", "medium", "low"]) {
      const segment = document.getElementById(`risk-donut-${level}`);
      const share = total ? (counts[level] / total) * 100 : 0;
      if (segment) {
        segment.setAttribute("stroke-dasharray", `${share} ${100 - share}`);
        segment.setAttribute("stroke-dashoffset", String(-offset));
      }
      offset += share;
    }

    const description = document.getElementById("risk-chart-description");
    if (description) {
      description.textContent =
        `High ${counts.high}, medium ${counts.medium}, low ${counts.low}.`;
    }
    return { counts, total };
  };

  const readableEvent = (value) =>
    String(value).replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());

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
      timeCell.textContent = event.occurred_at;

      const sourceCell = document.createElement("td");
      sourceCell.className = "event-source";
      sourceCell.textContent = sourceLabels[event.source] || "Application event";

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

      const findingStatusCell = document.createElement("td");
      findingStatusCell.className = "event-finding-status";
      findingStatusCell.textContent = event.finding_status
        ? readableEvent(event.finding_status)
        : "No linked finding";

      row.append(
        eventCell,
        timeCell,
        sourceCell,
        riskCell,
        reasonCell,
        actionCell,
        findingStatusCell,
      );
      fragment.append(row);
    }

    tableBody.replaceChildren(fragment);
    table.hidden = events.length === 0;
    emptyState.hidden = events.length !== 0;
  };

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
      for (const level of riskLevels) {
        setText(`open-findings-${level}`, data.open_findings?.[level] ?? 0);
      }
      const freshness = document.getElementById("business-event-freshness");
      if (freshness) {
        freshness.textContent = data.latest_event
          ? `Latest recorded event: ${data.latest_event.occurred_at} · ${
              sourceLabels[data.latest_event.source] || "Application event"
            }`
          : "No events have been recorded in this workspace.";
      }
      const { counts: riskCounts, total: riskTotal } = renderRiskDistribution(
        data.risk_counts,
      );
      for (const level of riskLevels) {
        const amount = riskCounts[level];
        setText(`risk-count-${level}`, amount);
        const bar = document.getElementById(`risk-bar-${level}`);
        if (bar) {
          bar.value = amount;
          bar.max = riskTotal || 1;
        }
      }

      renderEvents(data.events);
      setText("events-count", `${data.events.length} recent`);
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
