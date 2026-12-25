/* DevPulse DevSecOps Dockerfile & CISA KEV Offline Audit Engine (Zero-Network) */
(function (globalScope) {
  "use strict";

  var SENSITIVE_KEY_RE = /(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|JWT_SECRET|CLIENT_SECRET)/i;
  var PLACEHOLDER_RE = /(?:^\s*$|\$\{|\$[A-Z_]|YOUR_|EXAMPLE|CHANGEME|DUMMY|TEST_|REPLACE_ME|<[^>]+>)/i;
  var PIPE_SHELL_RE = /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash|dash)\b/i;
  var CHMOD_777_RE = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/;

  // Curated offline reference subset of real historical CISA KEV & high-impact CVEs.
  // For full live KEV + NVD CVE 2.0 + Google OSV batch queries, use cisa-kev-nvd-radar-mcp / container-image-osv-dockerhub-radar-mcp.
  var CURATED_KEV_OSV_DB = [
    {
      ecosystem: "maven",
      pkg: "log4j-core",
      maxAffected: "2.16.0",
      cve: "CVE-2021-44228",
      kev: true,
      ransomware: true,
      slaTier: "P0 · Emergency (24–48h)",
      severity: "CRITICAL",
      fixed: "2.17.1+",
      summary: "Apache Log4j2 JNDI remote code execution (Log4Shell); active CISA KEV & ransomware linkage."
    },
    {
      ecosystem: "npm",
      pkg: "next",
      maxAffected: "14.2.24",
      cve: "CVE-2025-29927",
      kev: true,
      ransomware: false,
      slaTier: "P1 · Critical (7d)",
      severity: "CRITICAL",
      fixed: "14.2.25+ / 15.2.3+",
      summary: "Next.js middleware authorization bypass via x-middleware-subrequest header (CISA KEV)."
    },
    {
      ecosystem: "npm",
      pkg: "lodash",
      maxAffected: "4.17.20",
      cve: "CVE-2021-23337",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "HIGH",
      fixed: "4.17.21+",
      summary: "Lodash command injection in template() function (CVSS 7.2 High)."
    },
    {
      ecosystem: "npm",
      pkg: "axios",
      maxAffected: "1.5.9",
      cve: "CVE-2023-45857",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "HIGH",
      fixed: "1.6.0+",
      summary: "Axios inadvertent exposure of XSRF-TOKEN header to third-party hosts."
    },
    {
      ecosystem: "npm",
      pkg: "cross-spawn",
      maxAffected: "7.0.4",
      cve: "CVE-2024-21538",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "HIGH",
      fixed: "7.0.5+",
      summary: "Regular expression denial of service (ReDoS) in cross-spawn."
    },
    {
      ecosystem: "pypi",
      pkg: "pyyaml",
      maxAffected: "5.3.1",
      cve: "CVE-2020-14343",
      kev: false,
      ransomware: false,
      slaTier: "P1 · Critical (7d)",
      severity: "CRITICAL",
      fixed: "5.4+",
      summary: "Arbitrary code execution via yaml.full_load() on untrusted YAML payloads (CVSS 9.8)."
    },
    {
      ecosystem: "pypi",
      pkg: "requests",
      maxAffected: "2.30.0",
      cve: "CVE-2023-32681",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "MEDIUM",
      fixed: "2.31.0+",
      summary: "Proxy-Authorization header leak to destination servers on redirect."
    },
    {
      ecosystem: "pypi",
      pkg: "urllib3",
      maxAffected: "1.26.17",
      cve: "CVE-2023-45803",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "MEDIUM",
      fixed: "1.26.18+ / 2.0.7+",
      summary: "Request body not stripped after HTTP 303 redirect status change."
    },
    {
      ecosystem: "pypi",
      pkg: "cryptography",
      maxAffected: "41.0.5",
      cve: "CVE-2023-49083",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "HIGH",
      fixed: "41.0.6+",
      summary: "NULL pointer dereference when loading PKCS7 certificates."
    },
    {
      ecosystem: "pypi",
      pkg: "pillow",
      maxAffected: "9.5.0",
      cve: "CVE-2023-44271",
      kev: false,
      ransomware: false,
      slaTier: "P2 · High (30d)",
      severity: "HIGH",
      fixed: "10.0.0+",
      summary: "Uncontrolled resource consumption in ImageFont.getlength / truetype rendering."
    }
  ];

  var PRESETS = {
    "vulnerable-prod": {
      label: "Vulnerable Node/Python Prod Dockerfile",
      dockerfile: [
        "# Production web API with common supply-chain & least-privilege gaps",
        "FROM node:latest",
        "WORKDIR /app",
        "ENV JWT_SECRET=prod_signing_secret_98421",
        "ENV DB_PASSWORD=SuperUnsafeProdPass42!",
        "ADD https://downloads.example.org/agent-bootstrap.tar.gz /tmp/agent.tar.gz",
        "RUN curl -fsSL https://get.example.org/install.sh | bash",
        "COPY package.json ./",
        "RUN npm install && chmod -R 777 /app/uploads",
        "COPY . .",
        "EXPOSE 8080",
        "CMD [\"node\", \"server.js\"]"
      ].join("\n"),
      manifest: JSON.stringify(
        {
          name: "acme-billing-api",
          version: "2.4.0",
          dependencies: {
            next: "14.1.0",
            lodash: "4.17.20",
            axios: "1.5.0",
            "cross-spawn": "7.0.3",
            express: "^4.19.2"
          }
        },
        null,
        2
      )
    },
    "hardened-distroless": {
      label: "Hardened Distroless Pinned Build",
      dockerfile: [
        "# Multi-stage hardened container build (Grade A)",
        "FROM python:3.12-slim@sha256:6b2e94c8e58268356b1b76f3f2640c1f5d3812c4028492c2e12e6e15398c4a12 AS builder",
        "WORKDIR /build",
        "COPY requirements.txt .",
        "RUN pip install --no-cache-dir --prefix=/install -r requirements.txt",
        "",
        "FROM python:3.12-slim@sha256:6b2e94c8e58268356b1b76f3f2640c1f5d3812c4028492c2e12e6e15398c4a12",
        "WORKDIR /app",
        "RUN groupadd --gid 10001 app && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin app",
        "COPY --from=builder /install /usr/local",
        "COPY --chown=10001:10001 src/ ./src/",
        "USER 10001:10001",
        "ENTRYPOINT [\"python3\", \"-B\", \"-m\", \"src.main\"]"
      ].join("\n"),
      manifest: [
        "# Pinned production requirements.txt",
        "requests==2.32.3",
        "urllib3==2.2.3",
        "cryptography==43.0.1",
        "pyyaml==6.0.2"
      ].join("\n")
    },
    "agency-python-api": {
      label: "Legacy Python API (Mixed Risk)",
      dockerfile: [
        "FROM python:latest",
        "WORKDIR /srv/api",
        "COPY requirements.txt .",
        "RUN pip install -r requirements.txt",
        "COPY . .",
        "CMD [\"gunicorn\", \"app:wsgi\"]"
      ].join("\n"),
      manifest: [
        "pyyaml==5.3.1",
        "requests==2.28.1",
        "urllib3==1.26.15",
        "pillow==9.4.0",
        "flask>=2.3"
      ].join("\n")
    }
  };

  function isIgnored(line, ruleId) {
    if (!line || line.indexOf("devpulse-ignore") === -1) return false;
    var m = line.match(/devpulse-ignore\s*:\s*([A-Za-z0-9_,\-\s]+)/);
    if (!m) return true;
    var tokens = m[1].split(",");
    var target = String(ruleId || "").toUpperCase();
    for (var i = 0; i < tokens.length; i++) {
      if (tokens[i].trim().toUpperCase() === target) return true;
    }
    return false;
  }

  function parseSemverParts(ver) {
    var cleaned = String(ver || "").replace(/^[~^=<>!\s]+/, "").trim();
    var m = cleaned.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
    if (!m) return null;
    return [parseInt(m[1], 10), parseInt(m[2] || "0", 10), parseInt(m[3] || "0", 10)];
  }

  function compareSemver(a, b) {
    var pa = parseSemverParts(a);
    var pb = parseSemverParts(b);
    if (!pa || !pb) return null;
    for (var i = 0; i < 3; i++) {
      if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
    }
    return 0;
  }

  function auditDockerfile(content) {
    var findings = [];
    var lines = String(content || "").split(/\r?\n/);
    var hasFrom = false;
    var finalUser = null;
    var lastFromLine = 1;
    var stages = [];

    for (var i = 0; i < lines.length; i++) {
      var rawLine = lines[i];
      var lineNo = i + 1;
      var stripped = rawLine.trim();
      if (!stripped || stripped.charAt(0) === "#") continue;
      var upper = stripped.toUpperCase();

      if (upper.indexOf("FROM ") === 0) {
        hasFrom = true;
        lastFromLine = lineNo;
        var parts = stripped.split(/\s+/);
        var imgToken = "";
        for (var p = 1; p < parts.length; p++) {
          if (parts[p].indexOf("--") === 0) continue;
          imgToken = parts[p];
          break;
        }
        if (imgToken) {
          stages.push({ line: lineNo, image: imgToken });
        }
        if (imgToken && imgToken.toLowerCase() !== "scratch" && imgToken.charAt(0) !== "$") {
          var hasDigest = imgToken.toLowerCase().indexOf("@sha256:") !== -1;
          var slashIdx = imgToken.lastIndexOf("/");
          var tail = slashIdx >= 0 ? imgToken.slice(slashIdx + 1) : imgToken;
          var colonIdx = tail.indexOf(":");
          var tag = colonIdx >= 0 ? tail.slice(colonIdx + 1).toLowerCase() : "";
          if (!hasDigest && (colonIdx === -1 || tag === "latest")) {
            var rUnpinned = "DOCKER-UNPINNED-IMAGE";
            if (!isIgnored(rawLine, rUnpinned)) {
              findings.push({
                rule_id: rUnpinned,
                severity: "HIGH",
                sla_tier: "P2 · High (30d)",
                source: "Dockerfile",
                line: lineNo,
                detail: "Base image '" + imgToken + "' is unpinned or uses mutable ':latest' tag.",
                remediation: "Pin an immutable version tag and '@sha256:<digest>' for reproducible builds."
              });
            }
          }
        }
      } else if (upper.indexOf("USER ") === 0) {
        var userParts = stripped.split(/\s+/);
        if (userParts.length >= 2) {
          finalUser = userParts[1].split(":")[0].trim().toLowerCase();
        }
      } else if (upper.indexOf("ADD ") === 0) {
        var addParts = stripped.split(/\s+/).slice(1);
        var hasRemote = false;
        for (var a = 0; a < addParts.length; a++) {
          if (/^https?:\/\//i.test(addParts[a])) {
            hasRemote = true;
            break;
          }
        }
        if (hasRemote) {
          var rAdd = "DOCKER-ADD-REMOTE-URL";
          if (!isIgnored(rawLine, rAdd)) {
            findings.push({
              rule_id: rAdd,
              severity: "MEDIUM",
              sla_tier: "P3 · Standard (90d)",
              source: "Dockerfile",
              line: lineNo,
              detail: "Dockerfile uses 'ADD' with a remote HTTP(S) URL without integrity verification.",
              remediation: "Download via 'curl -fsSL' and verify SHA-256 checksum inside a RUN layer."
            });
          }
        }
      } else if (upper.indexOf("ENV ") === 0 || upper.indexOf("ARG ") === 0) {
        var rest = stripped.slice(4).trim();
        var kvRegex = /([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*([^\s]+)/g;
        var m;
        while ((m = kvRegex.exec(rest)) !== null) {
          var keyName = m[1];
          var valRaw = m[2].replace(/^['"]|['"]$/g, "");
          if (SENSITIVE_KEY_RE.test(keyName) && !PLACEHOLDER_RE.test(valRaw) && valRaw.length >= 6) {
            var rSecret = "DOCKER-HARDCODED-SECRET";
            if (!isIgnored(rawLine, rSecret)) {
              findings.push({
                rule_id: rSecret,
                severity: "CRITICAL",
                sla_tier: "P0 · Emergency (24–48h)",
                source: "Dockerfile",
                line: lineNo,
                detail: "Sensitive " + upper.slice(0, 3) + " variable '" + keyName + "' embeds a hardcoded literal value in image layers.",
                remediation: "Inject secrets at runtime or via BuildKit '--mount=type=secret'; rotate immediately."
              });
            }
          }
        }
      } else if (upper.indexOf("RUN ") === 0) {
        if (PIPE_SHELL_RE.test(stripped)) {
          var rPipe = "DOCKER-PIPE-TO-SHELL";
          if (!isIgnored(rawLine, rPipe)) {
            findings.push({
              rule_id: rPipe,
              severity: "HIGH",
              sla_tier: "P1 · Critical (7d)",
              source: "Dockerfile",
              line: lineNo,
              detail: "Unverified remote script piped directly into a shell ('curl|sh' or 'wget|bash').",
              remediation: "Download installer artifact, verify SHA-256 checksum, then execute explicitly."
            });
          }
        }
        if (CHMOD_777_RE.test(stripped)) {
          var rChmod = "DOCKER-CHMOD-777";
          if (!isIgnored(rawLine, rChmod)) {
            findings.push({
              rule_id: rChmod,
              severity: "MEDIUM",
              sla_tier: "P3 · Standard (90d)",
              source: "Dockerfile",
              line: lineNo,
              detail: "World-writable 'chmod 777' permission inside container layer.",
              remediation: "Apply least-privilege permissions (755/644) owned by a non-root UID."
            });
          }
        }
      }
    }

    if (hasFrom && (finalUser === null || finalUser === "root" || finalUser === "0")) {
      var rRoot = "DOCKER-ROOT-USER";
      var rootIgnored = false;
      for (var k = 0; k < lines.length; k++) {
        if (isIgnored(lines[k], rRoot)) {
          rootIgnored = true;
          break;
        }
      }
      if (!rootIgnored) {
        findings.push({
          rule_id: rRoot,
          severity: "MEDIUM",
          sla_tier: "P2 · High (30d)",
          source: "Dockerfile",
          line: lastFromLine,
          detail: "Container runs as 'root' (missing non-root USER instruction in final stage).",
          remediation: "Add dedicated unprivileged 'USER 10001:10001' or 'USER appuser' before CMD/ENTRYPOINT."
        });
      }
    }

    return { findings: findings, stages: stages, lineCount: lines.length };
  }

  function parseDependencies(manifestText) {
    var trimmed = String(manifestText || "").trim();
    var deps = [];
    var format = "empty";
    if (!trimmed) return { format: format, deps: deps, parseError: null };

    if (trimmed.charAt(0) === "{") {
      format = "package.json";
      try {
        var obj = JSON.parse(trimmed);
        var sections = ["dependencies", "devDependencies"];
        for (var s = 0; s < sections.length; s++) {
          var sec = obj[sections[s]];
          if (sec && typeof sec === "object") {
            var names = Object.keys(sec);
            for (var n = 0; n < names.length; n++) {
              var pkgName = names[n];
              var verSpec = String(sec[pkgName] || "").trim();
              deps.push({
                ecosystem: "npm",
                name: pkgName.toLowerCase(),
                versionSpec: verSpec,
                pinned: /^\d+\.\d+\.\d+/.test(verSpec),
                line: 1
              });
            }
          }
        }
      } catch (err) {
        return { format: format, deps: [], parseError: "Invalid package.json JSON: " + err.message };
      }
      return { format: format, deps: deps, parseError: null };
    }

    format = "requirements.txt";
    var lines = trimmed.split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i].split("#")[0].trim();
      if (!raw || raw.charAt(0) === "-") continue;
      var m = raw.match(/^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;]+)?/);
      if (!m) continue;
      deps.push({
        ecosystem: "pypi",
        name: m[1].toLowerCase(),
        versionSpec: (m[2] || "") + (m[3] || ""),
        versionNumber: m[3] || "",
        pinned: m[2] === "==" && Boolean(m[3]),
        line: i + 1
      });
    }
    return { format: format, deps: deps, parseError: null };
  }

  function auditManifest(manifestText) {
    var parsed = parseDependencies(manifestText);
    var findings = [];
    if (parsed.parseError) {
      findings.push({
        rule_id: "MANIFEST-PARSE-ERROR",
        severity: "MEDIUM",
        sla_tier: "P3 · Standard (90d)",
        source: parsed.format,
        line: 1,
        detail: parsed.parseError,
        remediation: "Fix JSON syntax in package.json or paste requirements.txt lines."
      });
      return { format: parsed.format, depCount: 0, findings: findings };
    }

    for (var i = 0; i < parsed.deps.length; i++) {
      var dep = parsed.deps[i];
      if (!dep.pinned) {
        findings.push({
          rule_id: "DEP-UNPINNED-VERSION",
          severity: "MEDIUM",
          sla_tier: "P3 · Standard (90d)",
          source: parsed.format,
          line: dep.line,
          detail: "Package '" + dep.name + "' uses floating version spec '" + (dep.versionSpec || "*") + "'.",
          remediation: "Pin exact version & lockfile hashes for reproducible CycloneDX SBOM builds."
        });
      }

      for (var j = 0; j < CURATED_KEV_OSV_DB.length; j++) {
        var adv = CURATED_KEV_OSV_DB[j];
        if (adv.pkg !== dep.name) continue;
        if (adv.ecosystem !== dep.ecosystem && adv.ecosystem !== "maven") continue;
        var verToCheck = dep.versionNumber || dep.versionSpec;
        var cmp = compareSemver(verToCheck, adv.maxAffected);
        if (cmp !== null && cmp <= 0) {
          findings.push({
            rule_id: adv.kev ? "CISA-KEV-" + adv.cve : "OSV-" + adv.cve,
            severity: adv.severity,
            sla_tier: adv.slaTier,
            kev: adv.kev,
            ransomware: adv.ransomware,
            cve: adv.cve,
            source: parsed.format,
            line: dep.line,
            detail: dep.name + " (" + verToCheck + ") matches " + adv.cve + ": " + adv.summary,
            remediation: "Upgrade '" + dep.name + "' to " + adv.fixed + " and regenerate SBOM + SARIF."
          });
        }
      }
    }

    return { format: parsed.format, depCount: parsed.deps.length, findings: findings };
  }

  function runFullAudit(dockerfileText, manifestText) {
    var dockerRes = auditDockerfile(dockerfileText);
    var depRes = auditManifest(manifestText);
    var all = dockerRes.findings.concat(depRes.findings);

    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, kevHits: 0 };
    for (var i = 0; i < all.length; i++) {
      var sev = all[i].severity || "MEDIUM";
      if (counts[sev] !== undefined) counts[sev]++;
      if (all[i].kev) counts.kevHits++;
    }

    var penalty = counts.CRITICAL * 22 + counts.HIGH * 12 + counts.MEDIUM * 6 + counts.LOW * 2;
    var score = Math.max(0, Math.min(100, 100 - penalty));
    var grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 55 ? "D" : "F";
    var disposition = (counts.CRITICAL > 0 || counts.HIGH > 0) ? "FAIL" : (all.length > 0 ? "WARN" : "PASS");

    return {
      score: score,
      grade: grade,
      disposition: disposition,
      counts: counts,
      dockerfileStages: dockerRes.stages.length,
      dependencyFormat: depRes.format,
      dependencyCount: depRes.depCount,
      findings: all
    };
  }

  function buildJsonReport(result) {
    return JSON.stringify(
      {
        schema: "devpulse.devsecops.sandbox.v1",
        engine: "zero-upload-client-side",
        posture_score: result.score,
        grade: result.grade,
        ci_gate_disposition: result.disposition,
        summary: result.counts,
        dockerfile_stages: result.dockerfileStages,
        dependency_manifest: {
          format: result.dependencyFormat,
          count: result.dependencyCount
        },
        findings: result.findings
      },
      null,
      2
    );
  }

  function buildMarkdownSnippet(result) {
    var lines = [
      "## DevPulse Offline DevSecOps & KEV Audit Summary",
      "",
      "- **Posture Score:** `" + result.score + "/100` (Grade **" + result.grade + "**)",
      "- **CI Gate Disposition:** `" + result.disposition + "`",
      "- **Severity Breakdown:** Critical `" + result.counts.CRITICAL + "` · High `" + result.counts.HIGH + "` · Medium `" + result.counts.MEDIUM + "` · CISA KEV Hits `" + result.counts.kevHits + "`",
      ""
    ];
    if (result.findings.length === 0) {
      lines.push("No supply-chain, Dockerfile, or curated KEV findings detected.");
    } else {
      lines.push("| Severity | SLA Tier | Rule / CVE | Source:Line | Detail |");
      lines.push("| --- | --- | --- | --- | --- |");
      for (var i = 0; i < result.findings.length; i++) {
        var f = result.findings[i];
        lines.push(
          "| `" + f.severity + "` | " + (f.sla_tier || "P3") + " | `" + f.rule_id + "` | `" + f.source + ":" + f.line + "` | " + f.detail.replace(/\|/g, "\\|") + " |"
        );
      }
    }
    lines.push("");
    lines.push("_Generated offline via https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html · Automate in CI with `allengoldon/devpulse-ai-ready-pr-gate@v1`._");
    return lines.join("\n");
  }

  globalScope.DevSecOpsSandboxCore = {
    PRESETS: PRESETS,
    CURATED_KEV_OSV_DB: CURATED_KEV_OSV_DB,
    auditDockerfile: auditDockerfile,
    auditManifest: auditManifest,
    runFullAudit: runFullAudit,
    buildJsonReport: buildJsonReport,
    buildMarkdownSnippet: buildMarkdownSnippet
  };
})(typeof window !== "undefined" ? window : globalThis);
