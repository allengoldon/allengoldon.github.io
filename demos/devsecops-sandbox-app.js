/* DevPulse DevSecOps Interactive Sandbox Controller (Zero-Network, Safe DOM) */
(function () {
  "use strict";

  var Core = typeof window !== "undefined" ? window.DevSecOpsSandboxCore : null;
  if (!Core || typeof document === "undefined") return;

  var currentResult = null;
  var activeExportMode = "json";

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

  function severityClass(sev) {
    if (sev === "CRITICAL") return "badge badge-crit";
    if (sev === "HIGH") return "badge badge-high";
    if (sev === "MEDIUM") return "badge badge-med";
    return "badge badge-info";
  }

  function renderResults(res) {
    currentResult = res;
    var kpiHost = document.getElementById("kpi-host");
    var tbody = document.getElementById("findings-tbody");
    var emptyMsg = document.getElementById("findings-empty");
    var exportOut = document.getElementById("export-output");
    var sideSummary = document.getElementById("sidebar-live-summary");

    clearNode(kpiHost);
    var scoreTone = res.score >= 85 ? "tone-ok" : res.score >= 65 ? "tone-warn" : "tone-crit";
    var dispTone = res.disposition === "PASS" ? "tone-ok" : res.disposition === "WARN" ? "tone-warn" : "tone-crit";
    var cards = [
      { val: res.score + "/100", lbl: "Posture (" + res.grade + ")", tone: scoreTone },
      { val: res.disposition, lbl: "CI Gate", tone: dispTone },
      { val: String(res.counts.CRITICAL), lbl: "Critical", tone: res.counts.CRITICAL > 0 ? "tone-crit" : "tone-ok" },
      { val: String(res.counts.HIGH), lbl: "High", tone: res.counts.HIGH > 0 ? "tone-high" : "tone-ok" },
      { val: String(res.counts.MEDIUM), lbl: "Medium", tone: res.counts.MEDIUM > 0 ? "tone-warn" : "tone-ok" },
      { val: String(res.counts.kevHits), lbl: "CISA KEV Hits", tone: res.counts.kevHits > 0 ? "tone-crit" : "tone-ok" }
    ];
    for (var i = 0; i < cards.length; i++) {
      var c = el("div", "kpi-card");
      c.appendChild(el("div", "kpi-num " + cards[i].tone, cards[i].val));
      c.appendChild(el("div", "kpi-lbl", cards[i].lbl));
      kpiHost.appendChild(c);
    }

    clearNode(tbody);
    if (res.findings.length === 0) {
      emptyMsg.classList.remove("hidden");
    } else {
      emptyMsg.classList.add("hidden");
      for (var fIdx = 0; fIdx < res.findings.length; fIdx++) {
        var f = res.findings[fIdx];
        var tr = el("tr", f.severity === "CRITICAL" ? "row-crit" : f.severity === "HIGH" ? "row-warn" : "");

        var tdSev = el("td");
        tdSev.appendChild(el("span", severityClass(f.severity), f.severity));
        if (f.kev) {
          tdSev.appendChild(document.createTextNode(" "));
          tdSev.appendChild(el("span", "badge badge-crit", "CISA KEV"));
        }
        tr.appendChild(tdSev);

        var tdSla = el("td");
        tdSla.appendChild(el("span", "badge badge-info", f.sla_tier || "P3 · 90d"));
        tr.appendChild(tdSla);

        var tdRule = el("td");
        tdRule.appendChild(el("code", "", f.rule_id));
        tdRule.appendChild(document.createElement("br"));
        tdRule.appendChild(el("span", "muted", f.source + ":" + f.line));
        tr.appendChild(tdRule);

        var tdDetail = el("td");
        tdDetail.appendChild(el("div", "", f.detail));
        tdDetail.appendChild(el("div", "muted", "Fix: " + f.remediation));
        tr.appendChild(tdDetail);

        tbody.appendChild(tr);
      }
    }

    if (sideSummary) {
      sideSummary.textContent =
        "Current scan: " +
        res.score +
        "/100 (Grade " +
        res.grade +
        ") · " +
        res.findings.length +
        " finding(s) across " +
        res.dockerfileStages +
        " Docker stage(s) and " +
        res.dependencyCount +
        " parsed dependencies.";
    }

    if (exportOut) {
      exportOut.textContent =
        activeExportMode === "markdown" ? Core.buildMarkdownSnippet(res) : Core.buildJsonReport(res);
    }
  }

  function runAuditNow() {
    var dfInput = document.getElementById("dockerfile-input");
    var mfInput = document.getElementById("manifest-input");
    if (!dfInput || !mfInput) return;
    var res = Core.runFullAudit(dfInput.value, mfInput.value);
    renderResults(res);
  }

  function loadPreset(presetKey) {
    var preset = Core.PRESETS[presetKey];
    if (!preset) return;
    document.getElementById("dockerfile-input").value = preset.dockerfile;
    document.getElementById("manifest-input").value = preset.manifest;
    runAuditNow();
  }

  function showToast(msg) {
    var banner = document.getElementById("copy-status");
    if (!banner) return;
    banner.textContent = msg;
    banner.classList.remove("hidden");
  }

  function init() {
    var presetBtns = document.querySelectorAll("[data-preset]");
    for (var i = 0; i < presetBtns.length; i++) {
      presetBtns[i].addEventListener("click", function () {
        loadPreset(this.getAttribute("data-preset"));
      });
    }

    var runBtn = document.getElementById("btn-run-audit");
    if (runBtn) runBtn.addEventListener("click", runAuditNow);

    var modeJson = document.getElementById("btn-export-json");
    var modeMd = document.getElementById("btn-export-md");
    if (modeJson) {
      modeJson.addEventListener("click", function () {
        activeExportMode = "json";
        if (currentResult) renderResults(currentResult);
      });
    }
    if (modeMd) {
      modeMd.addEventListener("click", function () {
        activeExportMode = "markdown";
        if (currentResult) renderResults(currentResult);
      });
    }

    var copyBtn = document.getElementById("btn-copy-export");
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        var exportOut = document.getElementById("export-output");
        if (!exportOut) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(exportOut.textContent).then(function () {
            showToast("Copied " + activeExportMode.toUpperCase() + " audit snippet to clipboard.");
          });
        } else {
          showToast("Select and copy the snippet below (clipboard API unavailable in this context).");
        }
      });
    }

    var dlBtn = document.getElementById("btn-download-json");
    if (dlBtn) {
      dlBtn.addEventListener("click", function () {
        if (!currentResult) return;
        var blob = new Blob([Core.buildJsonReport(currentResult)], { type: "application/json;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = "devpulse-devsecops-audit.json";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast("Downloaded devpulse-devsecops-audit.json locally.");
      });
    }

    var dfFile = document.getElementById("dockerfile-file");
    if (dfFile) {
      dfFile.addEventListener("change", function (ev) {
        var file = ev.target.files && ev.target.files[0];
        if (!file) return;
        var reader = new FileReader();
        reader.onload = function () {
          document.getElementById("dockerfile-input").value = String(reader.result || "");
          runAuditNow();
        };
        reader.readAsText(file);
      });
    }

    loadPreset("vulnerable-prod");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
