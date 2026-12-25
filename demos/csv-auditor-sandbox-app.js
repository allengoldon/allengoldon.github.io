/* DevPulse Local CSV & Invoice Auditor Interactive Sandbox Controller (Zero-Network, Safe DOM) */
(function () {
  "use strict";

  var Core = typeof window !== "undefined" ? window.CsvAuditorSandboxCore : null;
  if (!Core || typeof document === "undefined") return;

  var currentResult = null;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function renderResults(res) {
    currentResult = res;
    var kpiHost = document.getElementById("csv-kpi-host");
    var currencyHost = document.getElementById("csv-currency-summary");
    var tbody = document.getElementById("csv-issues-tbody");
    var emptyMsg = document.getElementById("csv-issues-empty");
    var cleanPreview = document.getElementById("csv-clean-preview");
    var sideSummary = document.getElementById("csv-sidebar-summary");

    clearNode(kpiHost);
    var scoreTone = res.summary.healthScore >= 85 ? "tone-ok" : res.summary.healthScore >= 60 ? "tone-warn" : "tone-crit";
    var cards = [
      { val: res.summary.healthScore + "/100", lbl: "Health Score", tone: scoreTone },
      { val: String(res.meta.totalRows), lbl: "Rows Audited", tone: "" },
      { val: String(res.summary.criticalCount), lbl: "Critical Flags", tone: res.summary.criticalCount > 0 ? "tone-crit" : "tone-ok" },
      { val: String(res.summary.warningCount), lbl: "Warnings", tone: res.summary.warningCount > 0 ? "tone-warn" : "tone-ok" },
      { val: String(res.summary.formulaCellCount), lbl: "Formula Risks", tone: res.summary.formulaCellCount > 0 ? "tone-crit" : "tone-ok" },
      { val: String(res.meta.cleanRowsCount), lbl: "Clean Rows Out", tone: "tone-ok" }
    ];
    for (var i = 0; i < cards.length; i++) {
      var card = el("div", "kpi-card");
      card.appendChild(el("div", "kpi-num " + cards[i].tone, cards[i].val));
      card.appendChild(el("div", "kpi-lbl", cards[i].lbl));
      kpiHost.appendChild(card);
    }

    if (currencyHost) {
      var parts = [];
      var currencies = Object.keys(res.summary.currencyTotals);
      for (var c = 0; c < currencies.length; c++) {
        var code = currencies[c];
        var t = res.summary.currencyTotals[code];
        parts.push(code + ": Net " + t.net.toFixed(2) + " / Tax " + t.tax.toFixed(2) + " (" + t.rows + " rows)");
      }
      var delimLabel = res.meta.delimiter === "\t" ? "TAB" : res.meta.delimiter;
      currencyHost.textContent =
        "Detected delimiter: '" + delimLabel + "' · Totals: " + (parts.length ? parts.join(" | ") : "No numeric amounts parsed");
    }

    clearNode(tbody);
    if (res.issues.length === 0) {
      emptyMsg.classList.remove("hidden");
    } else {
      emptyMsg.classList.add("hidden");
      for (var j = 0; j < res.issues.length; j++) {
        var issue = res.issues[j];
        var tr = el("tr", issue.severity === "CRITICAL" ? "row-crit" : "row-warn");

        var tdRow = el("td");
        tdRow.appendChild(el("strong", "", "Row " + issue.rowNumber));
        tr.appendChild(tdRow);

        var tdSev = el("td");
        tdSev.appendChild(el("span", issue.severity === "CRITICAL" ? "badge badge-crit" : "badge badge-warn", issue.severity));
        tr.appendChild(tdSev);

        var tdCode = el("td");
        tdCode.appendChild(el("code", "", issue.code));
        tr.appendChild(tdCode);

        var tdMsg = el("td", "", issue.message);
        tr.appendChild(tdMsg);

        tbody.appendChild(tr);
      }
    }

    if (cleanPreview) {
      cleanPreview.textContent = Core.exportCleanCsv(res).replace(/^\uFEFF/, "");
    }

    if (sideSummary) {
      sideSummary.textContent =
        "Live check caught " +
        res.issues.length +
        " anomaly flag(s) across " +
        res.meta.totalRows +
        " row(s) and neutralized " +
        res.summary.formulaCellCount +
        " spreadsheet formula trigger(s) locally in browser.";
    }
  }

  function runAuditNow() {
    var input = document.getElementById("csv-input");
    if (!input) return;
    renderResults(Core.runAudit(input.value));
  }

  function loadPreset(key) {
    var preset = Core.PRESETS[key];
    if (!preset) return;
    document.getElementById("csv-input").value = preset.csv;
    runAuditNow();
  }

  function showStatus(msg) {
    var elStatus = document.getElementById("csv-export-status");
    if (!elStatus) return;
    elStatus.textContent = msg;
    elStatus.classList.remove("hidden");
  }

  function downloadFile(content, filename, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function loadLocalFile(file) {
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      document.getElementById("csv-input").value = String(reader.result || "");
      runAuditNow();
      showStatus("Loaded local file '" + file.name + "' strictly in browser memory (0 bytes uploaded).");
    };
    reader.readAsText(file);
  }

  function init() {
    var presetBtns = document.querySelectorAll("[data-csv-preset]");
    for (var i = 0; i < presetBtns.length; i++) {
      presetBtns[i].addEventListener("click", function () {
        loadPreset(this.getAttribute("data-csv-preset"));
      });
    }

    var runBtn = document.getElementById("btn-run-csv-audit");
    if (runBtn) runBtn.addEventListener("click", runAuditNow);

    var dlCsvBtn = document.getElementById("btn-download-clean-csv");
    if (dlCsvBtn) {
      dlCsvBtn.addEventListener("click", function () {
        if (!currentResult) return;
        downloadFile(Core.exportCleanCsv(currentResult), "devpulse-clean-formula-safe-invoices.csv", "text/csv;charset=utf-8");
        showStatus("Downloaded UTF-8 BOM Excel-safe clean CSV (deduplicated + formula-neutralized).");
      });
    }

    var dlJsonBtn = document.getElementById("btn-download-csv-json");
    if (dlJsonBtn) {
      dlJsonBtn.addEventListener("click", function () {
        if (!currentResult) return;
        var report = JSON.stringify(
          {
            schema: "devpulse.csv_invoice_auditor.sandbox.v1",
            meta: currentResult.meta,
            summary: currentResult.summary,
            issues: currentResult.issues
          },
          null,
          2
        );
        downloadFile(report, "devpulse-csv-invoice-audit.json", "application/json;charset=utf-8");
        showStatus("Downloaded structured JSON audit report locally.");
      });
    }

    var fileInput = document.getElementById("csv-file-input");
    if (fileInput) {
      fileInput.addEventListener("change", function (ev) {
        loadLocalFile(ev.target.files && ev.target.files[0]);
      });
    }

    var dropzone = document.getElementById("csv-dropzone");
    if (dropzone) {
      dropzone.addEventListener("dragover", function (ev) {
        ev.preventDefault();
        dropzone.classList.add("dragover");
      });
      dropzone.addEventListener("dragleave", function () {
        dropzone.classList.remove("dragover");
      });
      dropzone.addEventListener("drop", function (ev) {
        ev.preventDefault();
        dropzone.classList.remove("dragover");
        var file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
        loadLocalFile(file);
      });
    }

    loadPreset("us-payouts");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
