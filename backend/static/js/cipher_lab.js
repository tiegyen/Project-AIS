/* Cipher Lab frontend controller */

(function (window, document) {
  "use strict";

  const KEY_HINTS = {
    caesar: "Caesar nhận khóa số nguyên (ví dụ: 3, 7, 13).",
    vigenere: "Vigenère nhận từ khóa chữ cái (ví dụ: VAULT, SECRET).",
    rail_fence: "Rail Fence nhận số hàng rào nguyên >= 2 (ví dụ: 3, 4).",
    playfair: "Playfair nhận từ khóa chữ cái cho ma trận 5x5 (ví dụ: MONARCHY).",
    transposition: "Hoán vị cột nhận từ khóa chữ hoặc số cột (ví dụ: CRYPTO hoặc 4).",
  };

  const DEFAULT_KEYS = {
    caesar: "3",
    vigenere: "VAULT",
    rail_fence: "3",
    playfair: "MONARCHY",
    transposition: "CRYPTO",
  };

  let freqChart = null;

  function updateKeyHint() {
    const algEl = document.getElementById("cipherAlgorithm");
    const keyEl = document.getElementById("cipherKey");
    const hintEl = document.getElementById("cipherKeyHint");
    if (!algEl || !keyEl || !hintEl) return;

    const alg = algEl.value;
    hintEl.textContent = KEY_HINTS[alg] || "";
    if (!keyEl.dataset.userEdited) {
      keyEl.value = DEFAULT_KEYS[alg] || "";
    }
  }

  function extractResultText(data) {
    if (!data) return "";
    if (typeof data === "string") return data;
    return (
      data.result ??
      data.output ??
      data.ciphertext ??
      data.plaintext ??
      ""
    );
  }

  async function runCipher(mode) {
    const alg = document.getElementById("cipherAlgorithm")?.value || "caesar";
    const key = document.getElementById("cipherKey")?.value ?? "";
    const text = document.getElementById("cipherInputText")?.value || "";
    const outEl = document.getElementById("cipherOutputText");

    if (!text.trim()) {
      window.VaultUI.toast("Vui lòng nhập văn bản đầu vào.", "warn");
      return;
    }

    const endpoint = mode === "encrypt" ? "/api/ciphers/encrypt" : "/api/ciphers/decrypt";
    try {
      const res = await window.VaultUI.apiFetch(endpoint, {
        method: "POST",
        body: { algorithm: alg, text: text, key: key },
      });
      const resultText = extractResultText(res.data);
      if (outEl) outEl.value = resultText;
      window.VaultUI.toast(
        mode === "encrypt" ? "Đã mã hóa văn bản." : "Đã giải mã văn bản.",
        "success",
        2400
      );
      await analyzeFrequency();
    } catch (err) {
      window.VaultUI.toast(err.message || "Không thể xử lý thuật toán.", "error");
    }
  }

  function renderFrequencyChart(rows) {
    const canvas = document.getElementById("frequencyChart");
    if (!canvas || typeof window.Chart === "undefined") return;

    const labels = rows.map((r) => r.char);
    const values = rows.map((r) => Number(r.percent || 0));

    if (freqChart) {
      freqChart.data.labels = labels;
      freqChart.data.datasets[0].data = values;
      freqChart.update();
      return;
    }

    freqChart = new window.Chart(canvas.getContext("2d"), {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Tần suất (%)",
            data: values,
            backgroundColor: "rgba(56, 189, 248, 0.72)",
            borderColor: "#38BDF8",
            borderWidth: 1,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "#0B1220",
            borderColor: "#334155",
            borderWidth: 1,
            titleColor: "#F8FAFC",
            bodyColor: "#7DD3FC",
            callbacks: {
              label: function (ctx) {
                const row = rows[ctx.dataIndex] || {};
                const count = row.count !== undefined ? ` (${row.count} lần)` : "";
                return ` ${Number(ctx.parsed.y).toFixed(2)}%${count}`;
              },
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: {
              color: "#94A3B8",
              font: { family: "'Fira Code', monospace", size: 11 },
            },
          },
          y: {
            beginAtZero: true,
            grid: { color: "rgba(51, 65, 85, 0.55)" },
            ticks: {
              color: "#94A3B8",
              font: { family: "'Fira Code', monospace", size: 11 },
              callback: function (v) {
                return v + "%";
              },
            },
          },
        },
      },
    });
  }

  async function analyzeFrequency() {
    const source = document.getElementById("freqSourceSelect")?.value || "output";
    const outText = document.getElementById("cipherOutputText")?.value || "";
    const inText = document.getElementById("cipherInputText")?.value || "";
    const targetText =
      source === "output" && outText.trim() ? outText : inText;

    if (!targetText.trim()) {
      window.VaultUI.toast("Chưa có văn bản để phân tích tần suất.", "warn");
      return;
    }

    try {
      const res = await window.VaultUI.apiFetch("/api/ciphers/frequency", {
        method: "POST",
        body: { text: targetText },
      });
      const data = res.data || {};
      let rows = [];

      if (Array.isArray(data.frequencies)) {
        rows = data.frequencies;
      } else if (data.frequencies && typeof data.frequencies === "object") {
        rows = Object.keys(data.frequencies).map((ch) => ({
          char: ch,
          count: 0,
          percent: Number(data.frequencies[ch] || 0),
        }));
      }

      const totalEl = document.getElementById("freqTotalLetters");
      const topEl = document.getElementById("freqTopChar");
      if (totalEl) totalEl.textContent = String(data.total_letters ?? 0);

      if (topEl) {
        const sorted = [...rows].sort((a, b) => Number(b.percent) - Number(a.percent));
        const top = sorted[0];
        topEl.textContent =
          top && Number(top.percent) > 0
            ? `${top.char} (${Number(top.percent).toFixed(1)}%)`
            : "-";
      }

      renderFrequencyChart(rows);
    } catch (err) {
      window.VaultUI.toast(err.message || "Lỗi phân tích tần suất.", "error");
    }
  }

  async function runCaesarCrack() {
    const crackInput = document.getElementById("crackInputText");
    const tbody = document.getElementById("crackTableBody");
    const bestBox = document.getElementById("crackBestMatch");
    const bestShiftEl = document.getElementById("crackBestShift");
    const bestScoreEl = document.getElementById("crackBestScore");
    const bestTextEl = document.getElementById("crackBestText");

    const ciphertext = crackInput ? crackInput.value : "";
    if (!ciphertext.trim()) {
      window.VaultUI.toast("Vui lòng nhập bản mã Caesar để vét cạn.", "warn");
      return;
    }

    try {
      const res = await window.VaultUI.apiFetch("/api/ciphers/caesar-crack", {
        method: "POST",
        body: { ciphertext: ciphertext, text: ciphertext },
      });
      const data = res.data || {};
      const candidates = Array.isArray(data)
        ? data
        : data.candidates || data.results || [];

      if (!candidates.length) {
        if (tbody) {
          tbody.innerHTML =
            '<tr><td colspan="3" class="text-center text-vault-muted py-3">Không có dữ liệu kết quả.</td></tr>';
        }
        return;
      }

      let best = data.best_match || data.best || candidates[0];
      candidates.forEach((c) => {
        if (Number(c.score ?? -Infinity) > Number(best.score ?? -Infinity)) {
          best = c;
        }
      });

      if (bestBox && best) {
        bestBox.classList.remove("d-none");
        if (bestShiftEl) bestShiftEl.textContent = `Shift #${best.shift}`;
        if (bestScoreEl) bestScoreEl.textContent = Number(best.score || 0).toFixed(2);
        if (bestTextEl) bestTextEl.textContent = best.plaintext || "";
      }

      if (tbody) {
        tbody.innerHTML = "";
        candidates.forEach((item) => {
          const isBest = best && Number(item.shift) === Number(best.shift);
          const tr = document.createElement("tr");
          if (isBest) tr.className = "vault-row-highlight";

          const tdShift = document.createElement("td");
          tdShift.className = "font-mono fw-semibold text-nowrap";
          tdShift.textContent = `#${item.shift}`;
          if (isBest) {
            const badge = document.createElement("span");
            badge.className = "vault-badge vault-badge-green ms-2";
            badge.textContent = "Khớp nhất";
            tdShift.appendChild(badge);
          }

          const tdScore = document.createElement("td");
          tdScore.className = "font-mono text-vault-cyan text-nowrap";
          tdScore.textContent = Number(item.score || 0).toFixed(2);

          const tdText = document.createElement("td");
          tdText.className = "font-mono text-break";
          tdText.textContent = item.plaintext || "";

          tr.appendChild(tdShift);
          tr.appendChild(tdScore);
          tr.appendChild(tdText);
          tbody.appendChild(tr);
        });
      }

      window.VaultUI.toast("Hoàn tất vét cạn 25 khóa Caesar.", "success", 2400);
    } catch (err) {
      window.VaultUI.toast(err.message || "Lỗi vét cạn Caesar.", "error");
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    const algEl = document.getElementById("cipherAlgorithm");
    const keyEl = document.getElementById("cipherKey");
    if (algEl) {
      algEl.addEventListener("change", updateKeyHint);
      updateKeyHint();
    }
    if (keyEl) {
      keyEl.addEventListener("input", function () {
        keyEl.dataset.userEdited = "1";
      });
    }

    document.getElementById("btnEncrypt")?.addEventListener("click", () => runCipher("encrypt"));
    document.getElementById("btnDecrypt")?.addEventListener("click", () => runCipher("decrypt"));

    document.getElementById("btnSwapText")?.addEventListener("click", function () {
      const inEl = document.getElementById("cipherInputText");
      const outEl = document.getElementById("cipherOutputText");
      if (inEl && outEl && outEl.value.trim()) {
        inEl.value = outEl.value;
        window.VaultUI.toast("Đã chuyển Output sang Input.", "info", 2000);
      }
    });

    document.getElementById("btnCopyOutput")?.addEventListener("click", function () {
      const outEl = document.getElementById("cipherOutputText");
      if (outEl) window.VaultUI.copyText(outEl.value, "kết quả");
    });

    document.getElementById("btnLoadSample")?.addEventListener("click", function () {
      const inEl = document.getElementById("cipherInputText");
      if (inEl) {
        inEl.value = "ATTACK AT DAWN SECURE FILE VAULT ENCRYPTED PAYLOAD";
        analyzeFrequency();
      }
    });

    document.getElementById("btnAnalyzeFreq")?.addEventListener("click", analyzeFrequency);
    document.getElementById("btnRefreshFreq")?.addEventListener("click", analyzeFrequency);

    document.getElementById("btnUseOutputForCrack")?.addEventListener("click", function () {
      const outEl = document.getElementById("cipherOutputText");
      const crackEl = document.getElementById("crackInputText");
      if (outEl && crackEl && outEl.value.trim()) {
        crackEl.value = outEl.value;
      } else {
        window.VaultUI.toast("Chưa có kết quả ở khung Output.", "warn");
      }
    });

    document.getElementById("btnCaesarCrack")?.addEventListener("click", runCaesarCrack);

    // Initial frequency analysis on default sample
    analyzeFrequency();
  });
})(window, document);
