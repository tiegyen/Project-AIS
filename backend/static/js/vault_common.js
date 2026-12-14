/* Shared frontend utilities for Secure File Vault Web UI */

(function (window) {
  "use strict";

  const ICON_PATHS = {
    success:
      '<path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />',
    error:
      '<path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z" />',
    warn:
      '<path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z" />',
    info:
      '<path stroke-linecap="round" stroke-linejoin="round" d="M11.25 11.25l.041-.02a.75.75 0 011.063.852l-.708 2.836a.75.75 0 001.063.853l.041-.021M21 12a9 9 0 11-18 0 9 9 0 0118 0zm-9-3.75h.008v.008H12V8.25z" />',
  };

  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function toast(message, type = "info", duration = 4200) {
    const container = document.getElementById("vault-toast-container");
    if (!container) return;

    const variant = ["success", "error", "warn", "info"].includes(type) ? type : "info";
    const colorMap = {
      success: "text-vault-green",
      error: "text-vault-red",
      warn: "text-vault-amber",
      info: "text-vault-cyan",
    };

    const el = document.createElement("div");
    el.className = `vault-toast toast-${variant}`;
    el.setAttribute("role", "status");
    el.setAttribute("aria-live", "polite");

    const left = document.createElement("div");
    left.className = "d-flex align-items-start gap-2";

    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.9");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", `icon-20 flex-shrink-0 mt-1 ${colorMap[variant]}`);
    svg.innerHTML = ICON_PATHS[variant];

    const textEl = document.createElement("div");
    textEl.className = "small";
    textEl.textContent = String(message || "");

    left.appendChild(svg);
    left.appendChild(textEl);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn-close btn-close-sm ms-2 flex-shrink-0";
    closeBtn.setAttribute("aria-label", "Đóng thông báo");
    closeBtn.addEventListener("click", () => el.remove());

    el.appendChild(left);
    el.appendChild(closeBtn);
    container.appendChild(el);

    if (duration > 0) {
      window.setTimeout(() => {
        if (el.parentNode) el.remove();
      }, duration);
    }
  }

  async function apiFetch(url, options = {}) {
    const opts = Object.assign({ credentials: "same-origin" }, options);
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});

    if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    } else if (typeof opts.body === "string" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    opts.headers = headers;

    const response = await fetch(url, opts);
    let payload = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      payload = await response.json();
    } else {
      const text = await response.text();
      try {
        payload = JSON.parse(text);
      } catch (_) {
        payload = { success: response.ok, message: text || response.statusText, data: null };
      }
    }

    if (!response.ok || (payload && payload.success === false)) {
      const err = new Error(
        (payload && payload.message) || `Lỗi HTTP ${response.status}`
      );
      err.status = response.status;
      err.errorCode = payload ? payload.error_code : null;
      err.payload = payload;
      throw err;
    }

    return payload;
  }

  async function copyText(text, label = "nội dung") {
    const value = String(text ?? "");
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const ta = document.createElement("textarea");
        ta.value = value;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      toast(`Đã sao chép ${label}.`, "success", 2500);
    } catch (_) {
      toast(`Không thể sao chép ${label}.`, "error", 3000);
    }
  }

  function formatBytes(bytes) {
    const num = Number(bytes || 0);
    if (!Number.isFinite(num) || num <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const idx = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
    const scaled = num / Math.pow(1024, idx);
    return `${scaled >= 10 || idx === 0 ? scaled.toFixed(0) : scaled.toFixed(1)} ${units[idx]}`;
  }

  function formatDateTime(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString("vi-VN", { hour12: false });
  }

  function initSidebar() {
    const sidebar = document.getElementById("vaultSidebar");
    const backdrop = document.getElementById("vaultSidebarBackdrop");
    const toggleBtn = document.getElementById("vaultSidebarToggle");
    const closeBtn = document.getElementById("vaultSidebarClose");

    if (!sidebar) return;

    function openMenu() {
      sidebar.classList.add("open");
      if (backdrop) backdrop.classList.add("show");
    }

    function closeMenu() {
      sidebar.classList.remove("open");
      if (backdrop) backdrop.classList.remove("show");
    }

    if (toggleBtn) toggleBtn.addEventListener("click", openMenu);
    if (closeBtn) closeBtn.addEventListener("click", closeMenu);
    if (backdrop) backdrop.addEventListener("click", closeMenu);

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && sidebar.classList.contains("open")) {
        closeMenu();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSidebar();
    const flashNodes = document.querySelectorAll("[data-vault-flash]");
    flashNodes.forEach(function (node) {
      const msg = node.getAttribute("data-vault-flash") || "";
      const category = node.getAttribute("data-vault-category") || "info";
      if (msg) {
        const mapped = category === "danger" ? "error" : category === "warning" ? "warn" : category;
        toast(msg, mapped);
      }
    });
  });

  window.VaultUI = {
    toast,
    apiFetch,
    escapeHtml,
    copyText,
    formatBytes,
    formatDateTime,
  };
})(window);
