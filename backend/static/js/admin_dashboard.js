/* Admin Monitoring Dashboard controller */

(function (window, document) {
  "use strict";

  const POLL_INTERVAL_MS = 4000;
  const MAX_POINTS = 20;

  let lineChart = null;
  let pollTimer = null;
  let userPaused = false;

  const labels = [];
  const cpuSeries = [];
  const ramSeries = [];

  const reducedMotion = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)").matches
    : false;

  function initChart() {
    const canvas = document.getElementById("monitoringLineChart");
    if (!canvas || typeof window.Chart === "undefined") return;

    lineChart = new window.Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels: labels,
        datasets: [
          {
            label: "CPU (%)",
            data: cpuSeries,
            borderColor: "#22C55E",
            backgroundColor: "rgba(34, 197, 94, 0.14)",
            borderWidth: 2,
            tension: 0.3,
            fill: true,
            pointRadius: 3,
          },
          {
            label: "RAM (%)",
            data: ramSeries,
            borderColor: "#38BDF8",
            backgroundColor: "rgba(56, 189, 248, 0.1)",
            borderWidth: 2,
            tension: 0.3,
            fill: true,
            pointRadius: 3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: reducedMotion ? false : { duration: 250 },
        interaction: { mode: "index", intersect: false },
        plugins: {
          legend: {
            labels: {
              color: "#CBD5E1",
              font: { family: "'Fira Sans', sans-serif", size: 12 },
            },
          },
          tooltip: {
            backgroundColor: "#0B1220",
            borderColor: "#334155",
            borderWidth: 1,
          },
        },
        scales: {
          x: {
            grid: { color: "rgba(51, 65, 85, 0.35)" },
            ticks: {
              color: "#94A3B8",
              font: { family: "'Fira Code', monospace", size: 11 },
            },
          },
          y: {
            min: 0,
            max: 100,
            grid: { color: "rgba(51, 65, 85, 0.55)" },
            ticks: {
              color: "#94A3B8",
              font: { family: "'Fira Code', monospace", size: 11 },
              callback: (v) => v + "%",
            },
          },
        },
      },
    });
  }

  function updateMetricsUI(data) {
    const metrics = data.metrics || data || {};
    const cpu = Number(metrics.cpu_percent ?? metrics.cpu ?? 0);
    const ram = Number(metrics.ram_percent ?? metrics.memory_percent ?? metrics.ram ?? 0);
    const ramUsed = metrics.ram_used_mb ?? metrics.memory_used_mb ?? null;
    const ramTotal = metrics.ram_total_mb ?? metrics.memory_total_mb ?? null;
    const conns = Number(
      metrics.active_connections ?? metrics.open_connections ?? metrics.connections ?? 0
    );

    const kpiCpu = document.getElementById("kpiCpu");
    const kpiCpuBar = document.getElementById("kpiCpuBar");
    const kpiRam = document.getElementById("kpiRam");
    const kpiRamBar = document.getElementById("kpiRamBar");
    const kpiRamDetail = document.getElementById("kpiRamDetail");
    const kpiConnections = document.getElementById("kpiConnections");
    const lastUpdatedAt = document.getElementById("lastUpdatedAt");

    if (kpiCpu) kpiCpu.textContent = `${cpu.toFixed(1)}%`;
    if (kpiCpuBar) kpiCpuBar.style.width = `${Math.min(100, Math.max(0, cpu))}%`;

    if (kpiRam) kpiRam.textContent = `${ram.toFixed(1)}%`;
    if (kpiRamBar) kpiRamBar.style.width = `${Math.min(100, Math.max(0, ram))}%`;
    if (kpiRamDetail) {
      kpiRamDetail.textContent =
        ramUsed !== null && ramTotal !== null
          ? `${Number(ramUsed).toFixed(0)} / ${Number(ramTotal).toFixed(0)} MB`
          : `Memory load ${ram.toFixed(1)}%`;
    }

    if (kpiConnections) kpiConnections.textContent = String(conns);

    const now = new Date();
    const timeLabel = now.toLocaleTimeString("vi-VN", { hour12: false });
    if (lastUpdatedAt) lastUpdatedAt.textContent = timeLabel;

    labels.push(timeLabel);
    cpuSeries.push(Number(cpu.toFixed(1)));
    ramSeries.push(Number(ram.toFixed(1)));
    if (labels.length > MAX_POINTS) {
      labels.shift();
      cpuSeries.shift();
      ramSeries.shift();
    }
    if (lineChart) lineChart.update();
  }

  function renderLevelBadge(level) {
    const normalized = String(level || "INFO").toUpperCase();
    let cls = "vault-badge-cyan";
    if (["CRITICAL", "ERROR", "HIGH", "DANGER"].includes(normalized)) {
      cls = "vault-badge-red";
    } else if (["WARN", "WARNING", "MEDIUM"].includes(normalized)) {
      cls = "vault-badge-amber";
    } else if (["OK", "SUCCESS"].includes(normalized)) {
      cls = "vault-badge-green";
    }
    return `<span class="vault-badge ${cls} font-mono">${window.VaultUI.escapeHtml(normalized)}</span>`;
  }

  function updateAlertsUI(data) {
    const payload = data || {};
    const alerts = Array.isArray(payload)
      ? payload
      : payload.alerts || payload.history || payload.items || [];

    const kpiAlertsCount = document.getElementById("kpiAlertsCount");
    const telegramBadge = document.getElementById("telegramBadge");
    const telegramConfigDetail = document.getElementById("telegramConfigDetail");
    const rateLimitBadge = document.getElementById("rateLimitBadge");
    const rateLimitDetail = document.getElementById("rateLimitDetail");
    const kpiTelegramState = document.getElementById("kpiTelegramState");
    const tbody = document.getElementById("alertsTableBody");

    if (kpiAlertsCount) kpiAlertsCount.textContent = String(alerts.length);

    const tg = payload.telegram || payload.telegram_config || {};
    const tgEnabled = Boolean(tg.configured ?? tg.enabled ?? payload.telegram_configured);
    if (telegramBadge) {
      telegramBadge.className = `vault-badge ${
        tgEnabled ? "vault-badge-green" : "vault-badge-amber"
      }`;
      telegramBadge.textContent = tgEnabled ? "Đã cấu hình" : "Chế độ Local / Mock";
    }
    if (telegramConfigDetail) {
      const chatId = tg.chat_id ? `Chat ID: ${tg.chat_id}` : "Chưa đặt TELEGRAM_BOT_TOKEN";
      telegramConfigDetail.textContent = tg.detail || chatId;
    }
    if (kpiTelegramState) {
      kpiTelegramState.textContent = tgEnabled
        ? "Telegram: Connected"
        : "Telegram: Local Log Mode";
    }

    const rl = payload.rate_limit || {};
    if (rateLimitBadge && rl.cooldown_seconds) {
      rateLimitBadge.textContent = `Cooldown ${rl.cooldown_seconds}s`;
    }
    if (rateLimitDetail && rl.rule) {
      rateLimitDetail.textContent = rl.rule;
    }

    if (!tbody) return;
    if (!alerts.length) {
      tbody.innerHTML =
        '<tr><td colspan="5" class="text-center text-vault-muted py-4">Chưa có cảnh báo bảo mật nào được ghi nhận.</td></tr>';
      return;
    }

    tbody.innerHTML = alerts
      .map((item) => {
        const ts = window.VaultUI.formatDateTime(item.timestamp || item.created_at);
        const category = window.VaultUI.escapeHtml(item.category || item.type || "system");
        const message = window.VaultUI.escapeHtml(item.message || item.details || "");
        const levelBadge = renderLevelBadge(item.level || item.severity);
        const rateLimited = Boolean(item.rate_limited);
        const sent = item.telegram_sent ?? item.sent;
        let deliveryBadge = '<span class="vault-badge vault-badge-muted">Logged</span>';
        if (rateLimited) {
          deliveryBadge = '<span class="vault-badge vault-badge-amber">Rate Limited</span>';
        } else if (sent === true) {
          deliveryBadge = '<span class="vault-badge vault-badge-green">Telegram Sent</span>';
        } else if (sent === false) {
          deliveryBadge = '<span class="vault-badge vault-badge-cyan">Local Only</span>';
        }

        return `
          <tr>
            <td class="font-mono text-nowrap">${window.VaultUI.escapeHtml(ts)}</td>
            <td class="font-mono text-vault-cyan">${category}</td>
            <td>${levelBadge}</td>
            <td>${message}</td>
            <td>${deliveryBadge}</td>
          </tr>
        `;
      })
      .join("");
  }

  async function refreshAll() {
    try {
      const [monRes, alertRes] = await Promise.all([
        window.VaultUI.apiFetch("/api/admin/monitoring"),
        window.VaultUI.apiFetch("/api/admin/alerts"),
      ]);
      updateMetricsUI(monRes.data || {});
      updateAlertsUI(alertRes.data || {});
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        stopPolling();
        window.location.href = "/admin/login";
        return;
      }
      window.VaultUI.toast(err.message || "Không thể tải dữ liệu giám sát.", "error");
    }
  }

  function updatePollingBadge() {
    const badge = document.getElementById("liveStatusBadge");
    const btn = document.getElementById("btnTogglePolling");
    if (badge) {
      badge.className = `vault-badge ${userPaused ? "vault-badge-amber" : "vault-badge-green"}`;
      badge.querySelector("span").textContent = userPaused
        ? "Đã tạm dừng"
        : "Live Polling (4s)";
    }
    if (btn) {
      btn.textContent = userPaused ? "Tiếp tục Polling" : "Tạm dừng Polling";
    }
  }

  function startPolling() {
    stopPolling();
    if (userPaused || document.hidden) return;
    pollTimer = window.setInterval(refreshAll, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initChart();
    refreshAll();
    startPolling();

    document.getElementById("btnRefreshMonitoring")?.addEventListener("click", refreshAll);
    document.getElementById("btnTogglePolling")?.addEventListener("click", function () {
      userPaused = !userPaused;
      updatePollingBadge();
      if (userPaused) {
        stopPolling();
      } else {
        refreshAll();
        startPolling();
      }
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        stopPolling();
      } else if (!userPaused) {
        refreshAll();
        startPolling();
      }
    });
  });
})(window, document);
