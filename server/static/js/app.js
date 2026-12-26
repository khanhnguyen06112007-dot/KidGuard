/* KidGuard Control Center — Theme Engine + API Helper + SVG Charts */

(function () {
  "use strict";

  const THEME_KEY = "kidguard_theme";

  function applyTheme(theme) {
    const resolved = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", resolved);
    localStorage.setItem(THEME_KEY, resolved);
    document.querySelectorAll(".js-theme-toggle").forEach((btn) => {
      btn.textContent = resolved === "dark" ? "☀️ Sáng" : "🌙 Tối";
    });
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY);
    applyTheme(saved || "dark");
  }

  function readCookie(name) {
    const parts = document.cookie ? document.cookie.split("; ") : [];
    for (const part of parts) {
      const idx = part.indexOf("=");
      if (idx > 0 && part.slice(0, idx) === name) {
        return decodeURIComponent(part.slice(idx + 1));
      }
    }
    return "";
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) return meta.content;
    return readCookie("kidguard_csrf");
  }

  function showToast(message, type = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = getCsrfToken();
      if (csrf) headers["X-CSRF-Token"] = csrf;
      if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, Object.assign({}, options, { method, headers, credentials: "same-origin" }));
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = { detail: await resp.text() };
    }
    if (!resp.ok) {
      const err = new Error(
        (data && typeof data.detail === "string" && data.detail) ||
          (data && Array.isArray(data.detail) && data.detail.map((d) => d.msg).join("; ")) ||
          `Lỗi ${resp.status}`
      );
      err.status = resp.status;
      err.data = data;
      err.retryAfter = resp.headers.get("Retry-After");
      throw err;
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function renderSvgBarChart(containerId, items, labelKey, valueKey, color = "#38bdf8") {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!items || items.length === 0) {
      el.innerHTML = '<p class="muted">Chưa có dữ liệu</p>';
      return;
    }
    const width = 620;
    const height = 195;
    const padX = 28;
    const padTop = 24;
    const padBottom = 32;
    const chartH = height - padTop - padBottom;
    const maxVal = Math.max(1, ...items.map((it) => Number(it[valueKey] || 0)));
    const step = (width - padX * 2) / items.length;
    const barW = Math.min(40, Math.max(10, step * 0.56));

    const bars = items
      .map((it, idx) => {
        const val = Number(it[valueKey] || 0);
        const barH = Math.round((val / maxVal) * chartH);
        const cx = padX + idx * step + step / 2;
        const x = cx - barW / 2;
        const y = padTop + chartH - barH;
        const rawLbl = String(it[labelKey] || "");
        const shortLbl = rawLbl.length > 5 ? rawLbl.slice(5) : rawLbl;
        return `
          <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(3, barH)}" rx="6" fill="${color}" opacity="0.9">
            <title>${escapeHtml(rawLbl)}: ${val.toFixed(1)}p</title>
          </rect>
          <text x="${cx.toFixed(1)}" y="${Math.max(13, y - 6).toFixed(1)}" text-anchor="middle" font-size="10" font-weight="700" fill="var(--chart-text)">${Math.round(val)}p</text>
          <text x="${cx.toFixed(1)}" y="${(height - 10).toFixed(1)}" text-anchor="middle" font-size="10" fill="var(--muted)">${escapeHtml(shortLbl)}</text>
        `;
      })
      .join("");

    el.innerHTML = `
      <svg class="svg-chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="xMidYMid meet">
        <line x1="${padX}" y1="${padTop + chartH}" x2="${width - padX}" y2="${padTop + chartH}" stroke="var(--chart-axis)" stroke-width="1.2" />
        ${bars}
      </svg>
    `;
  }

  initTheme();

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    document.querySelectorAll(".js-theme-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(current === "dark" ? "light" : "dark");
      });
    });

    const logoutBtn = document.getElementById("btn-logout");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        try {
          await apiFetch("/auth/logout", { method: "POST" });
        } catch (_) {}
        window.location.href = "/login";
      });
    }
  });

  window.KidGuard = {
    apiFetch,
    showToast,
    getCsrfToken,
    escapeHtml,
    renderSvgBarChart,
    applyTheme,
  };
})();
