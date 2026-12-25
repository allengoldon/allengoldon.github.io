/* DevPulse Local CSV & Invoice Instant Auditor Sandbox Core (Zero-Upload, Integer-Cent Safe) */
(function (globalScope) {
  "use strict";

  var HEADER_SYNONYMS = {
    date: [
      "date", "invoice date", "transaction date", "order date", "posted date",
      "datum", "rechnungsdatum", "日付", "取引日"
    ],
    amount: [
      "amount", "total", "total amount", "net amount", "gross", "gross amount",
      "price", "subtotal", "betrag", "summe", "金額", "合計"
    ],
    tax: [
      "tax amount", "vat amount", "gst amount", "tax", "vat", "gst", "mwst", "ust", "消費税", "税金"
    ],
    vendor: [
      "vendor", "merchant", "supplier", "payee", "customer", "client", "description",
      "memo", "lieferant", "beschreibung", "取引先", "摘要"
    ],
    invoiceId: [
      "invoiceid", "invoice", "invoice id", "invoice no", "invoice number", "inv #",
      "order id", "order number", "receipt", "reference", "rechnungsnummer", "請求書番号"
    ],
    currency: ["currency", "ccy", "curr", "währung", "通貨"]
  };

  var PRESETS = {
    "us-payouts": {
      label: "US Invoices (Duplicates + Formula Injection + Outlier)",
      csv: [
        "Date,Invoice ID,Vendor,Amount,Tax,Currency",
        "2026-11-01,INV-2026-1041,CloudHost Inc,$490.00,$39.20,USD",
        "2026-11-02,INV-2026-1042,Figma Enterprise,\"$1,250.00\",$100.00,USD",
        "2026-11-02,INV-2026-1042,Figma Enterprise,\"$1,250.00\",$100.00,USD",
        "2026-11-03,INV-2026-1043,CloudHost Inc,$490.00,$39.20,USD",
        "2026-11-05,INV-2026-1042,Figma Duplicate Ref,\"$1,250.00\",$100.00,USD",
        "2026-11-06,INV-2026-1045,\"=HYPERLINK(\"\"http://untrusted.example\"\",\"\"Verify Payout\"\")\",$320.00,$25.60,USD",
        "2026-11-07,INV-2026-1046,Stripe Atlas Filing,$180.00,$210.00,USD",
        "2026-11-08,INV-2026-1047,Linear App,$240.00,$19.20,USD",
        "2026-11-09,INV-2026-1048,AWS US-East-1,$615.40,$49.23,USD",
        "2026-11-10,INV-2026-1049,Hardware Mistype Corp,\"$48,500.00\",\"$3,880.00\",USD",
        "2026-11-11,INV-2026-1050,Broken Ragged Vendor,$195.00"
      ].join("\n")
    },
    "eu-german-b2b": {
      label: "EU / DE B2B Invoices (1.234,56 € · Semicolon CSV)",
      csv: [
        "Rechnungsdatum;Rechnungsnummer;Lieferant;Betrag;MwSt;Währung",
        "03.11.2026;RE-2026-081;Hetzner Online GmbH;1.234,56 €;234,57 €;EUR",
        "04.11.2026;RE-2026-082;NordCloud GmbH;450,00 €;85,50 €;EUR",
        "05.11.2026;RE-2026-083;NordCloud GmbH;450,00 €;85,50 €;EUR",
        "06.11.2026;RE-2026-081;Hetzner Duplikat;1.234,56 €;234,57 €;EUR",
        "08.11.2026;RE-2026-085;@SUM(1+1)*cmd_check;310,00 €;58,90 €;EUR",
        "09.11.2026;RE-2026-086;Berliner Steuerkanzlei;;0,00 €;EUR",
        "10.11.2026;RE-2026-087;DATEV eG;520,00 €;98,80 €;EUR"
      ].join("\n")
    },
    "jp-supplier-ledger": {
      label: "Japan Qualified Invoices (JPY ¥ · Japanese Headers)",
      csv: [
        "日付,請求書番号,取引先,金額,消費税,通貨",
        "2026/11/01,T-INV-901,さくらクラウド株式会社,¥33000,¥3000,JPY",
        "2026/11/02,T-INV-902,東京デザイン合同会社,¥88000,¥8000,JPY",
        "2026/11/03,T-INV-903,さくらクラウド株式会社,¥33000,¥3000,JPY",
        "2026/11/04,T-INV-902,東京デザイン合同会社,¥88000,¥8000,JPY",
        "2026/11/05,T-INV-905,大阪物流センター,¥44000,¥55000,JPY",
        "2026/11/06,T-INV-906,+IMPORTXML_TEST_VENDOR,¥22000,¥2000,JPY",
        "2026/11/07,T-INV-907,名古屋データ株式会社,¥55000,¥5000,JPY"
      ].join("\n")
    }
  };

  function stripBom(text) {
    if (typeof text !== "string") return "";
    return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  }

  function detectDelimiter(text) {
    var clean = stripBom(text);
    var candidates = [",", ";", "\t", "|"];
    var counts = [0, 0, 0, 0];
    var quoted = false;
    var firstNonWs = clean.search(/\S/);
    for (var i = firstNonWs; i >= 0 && i < clean.length; i++) {
      var ch = clean.charAt(i);
      if (ch === '"') quoted = !quoted;
      if (quoted) continue;
      if (ch === "\r" || ch === "\n") break;
      var idx = candidates.indexOf(ch);
      if (idx >= 0) counts[idx]++;
    }
    var bestIdx = 0;
    for (var k = 1; k < counts.length; k++) {
      if (counts[k] > counts[bestIdx]) bestIdx = k;
    }
    return candidates[bestIdx];
  }

  function parseCSV(text, forcedDelimiter) {
    var clean = stripBom(text);
    var delimiter = forcedDelimiter || detectDelimiter(clean);
    var headers = [];
    var rows = [];
    var raggedRows = [];
    var warnings = [];
    var line = 1;
    var start = 1;
    var quoted = false;
    var field = "";
    var values = [];

    function finishRow() {
      values.push(field.trim());
      field = "";
      var cells = values;
      values = [];
      var hasAny = false;
      for (var c = 0; c < cells.length; c++) {
        if (cells[c]) {
          hasAny = true;
          break;
        }
      }
      if (!hasAny) return;
      if (headers.length === 0) {
        var used = Object.create(null);
        for (var h = 0; h < cells.length; h++) {
          var base = cells[h] || "Column_" + (h + 1);
          var label = base;
          var suffix = 2;
          while (used[label]) label = base + " (" + suffix++ + ")";
          used[label] = true;
          headers.push(label);
        }
        return;
      }
      if (cells.length !== headers.length) {
        raggedRows.push({ rowNumber: start, expectedColumns: headers.length, actualColumns: cells.length });
      }
      var rec = Object.create(null);
      for (var j = 0; j < headers.length; j++) {
        rec[headers[j]] = cells[j] || "";
      }
      rows.push({ rowNumber: start, values: cells, record: rec });
    }

    for (var i = 0; i < clean.length; i++) {
      var ch = clean.charAt(i);
      if (ch === '"') {
        if (quoted && clean.charAt(i + 1) === '"') {
          field += '"';
          i++;
        } else {
          quoted = !quoted;
        }
      } else if (ch === "\r" || ch === "\n") {
        if (ch === "\r" && clean.charAt(i + 1) === "\n") {
          ch += clean.charAt(++i);
        }
        line++;
        if (quoted) {
          field += ch;
        } else {
          finishRow();
          start = line;
        }
      } else if (!quoted && ch === delimiter) {
        values.push(field.trim());
        field = "";
      } else {
        field += ch;
      }
    }
    if (quoted) {
      warnings.push({ code: "UNCLOSED_QUOTE", rowNumber: start, message: "Unclosed quoted field on row " + start + "." });
    }
    finishRow();
    return { delimiter: delimiter, headers: headers, rows: rows, raggedRows: raggedRows, warnings: warnings };
  }

  function detectColumns(headers) {
    var mapping = { date: null, amount: null, tax: null, vendor: null, invoiceId: null, currency: null };
    var used = Object.create(null);
    var roles = ["tax", "date", "amount", "invoiceId", "currency", "vendor"];

    for (var pass = 0; pass < 2; pass++) {
      for (var r = 0; r < roles.length; r++) {
        var role = roles[r];
        if (mapping[role]) continue;
        var syns = HEADER_SYNONYMS[role];
        for (var h = 0; h < headers.length; h++) {
          if (used[h]) continue;
          var norm = headers[h].toLowerCase().replace(/[_-]+/g, " ").trim();
          var matched = false;
          if (pass === 0) {
            matched = syns.indexOf(norm) !== -1;
          } else {
            for (var s = 0; s < syns.length; s++) {
              if (norm.indexOf(syns[s]) !== -1) {
                matched = true;
                break;
              }
            }
          }
          if (matched) {
            mapping[role] = headers[h];
            used[h] = true;
            break;
          }
        }
      }
    }
    return mapping;
  }

  function parseCurrencyNumber(raw) {
    if (raw === null || raw === undefined) return { ok: false, value: NaN, empty: true };
    var str = String(raw).trim();
    if (!str) return { ok: false, value: NaN, empty: true };
    var invalid = { ok: false, value: NaN, empty: false };
    var accounting = str.charAt(0) === "(" && str.charAt(str.length - 1) === ")";
    if (accounting) str = str.slice(1, -1).trim();
    var m = str.match(/^([+-]?)\s*([$€£¥]|USD|EUR|GBP|JPY|CAD|AUD|CHF)?\s*([+-]?)\s*(\d[\d., \u00a0\u202f]*)\s*([$€£¥]|USD|EUR|GBP|JPY|CAD|AUD|CHF)?$/i);
    if (!m || (m[2] && m[5]) || (m[1] && m[3])) return invalid;
    var sign = m[1] || m[3];
    if (accounting && sign) return invalid;
    var digits = m[4].trim().replace(/[\u00a0\u202f]/g, " ");
    if (/^\d{1,3}(,\d{3})+(\.\d{1,2})?$/.test(digits)) digits = digits.replace(/,/g, "");
    else if (/^\d{1,3}(\.\d{3})+(,\d{1,2})?$/.test(digits)) digits = digits.replace(/\./g, "");
    else if (!/^(?:\d+|\d{1,3}(?: \d{3})+)(?:[.,]\d{1,2})?$/.test(digits)) return invalid;
    var parts = digits.replace(/ /g, "").split(/[.,]/);
    var cents = Number(parts[0] + ((parts[1] || "") + "00").slice(0, 2));
    if (!Number.isSafeInteger(cents)) return invalid;
    if (accounting || sign === "-") cents = -cents;
    return {
      ok: true,
      value: cents / 100,
      cents: cents,
      currency: (m[2] || m[5] || "").toUpperCase(),
      empty: false
    };
  }

  function currencyOf(rec, cols, amtRes) {
    var code = cols.currency && rec[cols.currency];
    if (code) return code.trim().toUpperCase();
    var symMap = { "$": "USD", "€": "EUR", "£": "GBP", "¥": "JPY" };
    return symMap[amtRes.currency] || amtRes.currency || "USD";
  }

  function buildDateResult(year, month, day) {
    if (year < 1970 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
      return { ok: false, iso: "", timestamp: NaN, empty: false };
    }
    var dt = new Date(Date.UTC(year, month - 1, day));
    if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1 || dt.getUTCDate() !== day) {
      return { ok: false, iso: "", timestamp: NaN, empty: false };
    }
    var mm = month < 10 ? "0" + month : String(month);
    var dd = day < 10 ? "0" + day : String(day);
    return { ok: true, iso: year + "-" + mm + "-" + dd, timestamp: dt.getTime(), empty: false };
  }

  function parseFlexibleDate(raw) {
    var s = String(raw == null ? "" : raw).trim();
    if (!s) return { ok: false, iso: "", timestamp: NaN, empty: true };
    var iso = /^(\d{4})([-/.])(\d{1,2})\2(\d{1,2})$/.exec(s);
    if (iso) return buildDateResult(+iso[1], +iso[3], +iso[4]);
    var local = /^(\d{1,2})([./])(\d{1,2})\2(\d{4})$/.exec(s);
    if (local) {
      var dayFirst = local[2] === "." || +local[1] > 12;
      return buildDateResult(+local[4], +local[dayFirst ? 3 : 1], +local[dayFirst ? 1 : 3]);
    }
    return { ok: false, iso: "", timestamp: NaN, empty: false };
  }

  function isFormulaInjectionCell(val) {
    var s = String(val || "");
    if (!s) return false;
    var first = s.charAt(0);
    if (first === "=" || first === "@" || first === "\t" || first === "\r") return true;
    if ((first === "+" || first === "-") && !parseCurrencyNumber(s).ok) return true;
    return false;
  }

  function sanitizeFormulaCell(val) {
    var s = String(val == null ? "" : val);
    return isFormulaInjectionCell(s) ? "'" + s : s;
  }

  function quantile(sortedArr, q) {
    if (sortedArr.length === 0) return 0;
    var pos = (sortedArr.length - 1) * q;
    var base = Math.floor(pos);
    var rest = pos - base;
    if (sortedArr[base + 1] !== undefined) {
      return sortedArr[base] + rest * (sortedArr[base + 1] - sortedArr[base]);
    }
    return sortedArr[base];
  }

  function runAudit(csvText, options) {
    var opts = options || {};
    var nearDupWindowDays = typeof opts.nearDuplicateDays === "number" ? opts.nearDuplicateDays : 3;
    var parsed = parseCSV(csvText, opts.delimiter);
    var columns = detectColumns(parsed.headers);

    var issues = [];
    var seenExact = Object.create(null);
    var seenInvoice = Object.create(null);
    var vendorAmountDates = Object.create(null);
    var currencyTotals = Object.create(null);
    var cleanRows = [];
    var numericAbsAmounts = [];
    var rowMeta = [];
    var formulaCellCount = 0;

    function pushIssue(severity, code, rowNumber, message, details) {
      issues.push({
        severity: severity,
        code: code,
        rowNumber: rowNumber,
        message: message,
        details: details || {}
      });
    }

    for (var w = 0; w < parsed.warnings.length; w++) {
      pushIssue("WARNING", parsed.warnings[w].code, parsed.warnings[w].rowNumber, parsed.warnings[w].message);
    }

    // Check 7: Ragged columns
    for (var rg = 0; rg < parsed.raggedRows.length; rg++) {
      var rr = parsed.raggedRows[rg];
      pushIssue(
        "WARNING",
        "COLUMN_COUNT_MISMATCH",
        rr.rowNumber,
        "Row " + rr.rowNumber + " has " + rr.actualColumns + " columns (expected " + rr.expectedColumns + ").",
        rr
      );
    }

    for (var i = 0; i < parsed.rows.length; i++) {
      var item = parsed.rows[i];
      var rec = item.record;
      var rn = item.rowNumber;

      // Formula injection scan across all cells in row
      for (var hIdx = 0; hIdx < parsed.headers.length; hIdx++) {
        var colKey = parsed.headers[hIdx];
        var cellVal = rec[colKey];
        if (isFormulaInjectionCell(cellVal)) {
          formulaCellCount++;
          pushIssue(
            "CRITICAL",
            "FORMULA_INJECTION_RISK",
            rn,
            "Row " + rn + " column '" + colKey + "' starts with spreadsheet formula trigger: '" + cellVal.slice(0, 48) + "'.",
            { column: colKey, sample: cellVal.slice(0, 48) }
          );
        }
      }

      // Check 1: Exact duplicate row
      var rowSig = item.values.join("\u001f").toLowerCase();
      var isExactDup = Boolean(seenExact[rowSig]);
      if (isExactDup) {
        pushIssue(
          "CRITICAL",
          "EXACT_DUPLICATE_ROW",
          rn,
          "Row " + rn + " is an exact duplicate of row " + seenExact[rowSig] + ".",
          { duplicateOfRow: seenExact[rowSig] }
        );
      } else {
        seenExact[rowSig] = rn;
      }

      var rawDate = columns.date ? rec[columns.date] : "";
      var rawAmt = columns.amount ? rec[columns.amount] : "";
      var rawTax = columns.tax ? rec[columns.tax] : "";
      var rawVendor = columns.vendor ? rec[columns.vendor] : "";
      var rawInv = columns.invoiceId ? rec[columns.invoiceId] : "";

      var dateRes = columns.date ? parseFlexibleDate(rawDate) : { ok: true, iso: "", timestamp: NaN, empty: false };
      var amtRes = columns.amount ? parseCurrencyNumber(rawAmt) : { ok: true, value: 0, cents: 0, currency: "" };
      var taxRes = columns.tax && rawTax !== "" ? parseCurrencyNumber(rawTax) : { ok: true, value: 0, cents: 0, currency: "" };
      var currency = currencyOf(rec, columns, amtRes);

      // Check 4: Missing / invalid dates & amounts
      if (columns.date) {
        if (dateRes.empty) {
          pushIssue("WARNING", "MISSING_REQUIRED_FIELD", rn, "Row " + rn + " is missing a date value.", { field: columns.date });
        } else if (!dateRes.ok) {
          pushIssue("CRITICAL", "INVALID_DATE", rn, "Row " + rn + " has unparseable date '" + rawDate + "'.", { field: columns.date });
        }
      }
      if (columns.amount) {
        if (amtRes.empty) {
          pushIssue("CRITICAL", "MISSING_REQUIRED_FIELD", rn, "Row " + rn + " is missing an amount value.", { field: columns.amount });
        } else if (!amtRes.ok) {
          pushIssue("CRITICAL", "INVALID_AMOUNT", rn, "Row " + rn + " has unparseable amount '" + rawAmt + "'.", { field: columns.amount });
        }
      }

      // Check 2: Duplicate Invoice / Order ID
      var invKey = String(rawInv || "").trim().toUpperCase();
      if (columns.invoiceId && invKey) {
        if (seenInvoice[invKey]) {
          pushIssue(
            "CRITICAL",
            "DUPLICATE_INVOICE_ID",
            rn,
            "Duplicate invoice ID '" + rawInv + "' on row " + rn + " (first seen on row " + seenInvoice[invKey] + ").",
            { invoiceId: rawInv, firstRow: seenInvoice[invKey] }
          );
        } else {
          seenInvoice[invKey] = rn;
        }
      }

      // Check 5: Tax exceeds amount
      if (columns.tax && amtRes.ok && taxRes.ok && Math.abs(taxRes.value) > Math.abs(amtRes.value) && Math.abs(amtRes.value) > 0) {
        pushIssue(
          "CRITICAL",
          "TAX_EXCEEDS_AMOUNT",
          rn,
          "Row " + rn + " tax (" + taxRes.value.toFixed(2) + ") exceeds total amount (" + amtRes.value.toFixed(2) + ").",
          { tax: taxRes.value, amount: amtRes.value }
        );
      }

      // Check 3: Near-duplicate double charge within 3 days
      if (!isExactDup && columns.vendor && columns.amount && amtRes.ok && dateRes.ok && rawVendor.trim()) {
        var vaKey = JSON.stringify([currency, rawVendor.trim().toLowerCase(), amtRes.cents]);
        var prevList = vendorAmountDates[vaKey] || [];
        for (var p = 0; p < prevList.length; p++) {
          var diffDays = Math.abs(dateRes.timestamp - prevList[p].timestamp) / 86400000;
          if (diffDays <= nearDupWindowDays) {
            pushIssue(
              "WARNING",
              "NEAR_DUPLICATE_CHARGE",
              rn,
              "Possible double charge on row " + rn + ": '" + rawVendor + "' for " + amtRes.value.toFixed(2) + " " + currency + " within " + diffDays.toFixed(0) + " day(s) of row " + prevList[p].rowNumber + ".",
              { vendor: rawVendor, amount: amtRes.value, relatedRow: prevList[p].rowNumber, daysApart: diffDays }
            );
            break;
          }
        }
        prevList.push({ rowNumber: rn, timestamp: dateRes.timestamp });
        vendorAmountDates[vaKey] = prevList;
      }

      if (columns.amount && amtRes.ok) {
        var cTot = currencyTotals[currency] || (currencyTotals[currency] = { netCents: 0, taxCents: 0, rows: 0 });
        cTot.netCents += amtRes.cents;
        cTot.rows++;
        if (columns.tax && rawTax !== "" && taxRes.ok) {
          cTot.taxCents += taxRes.cents;
        }
        numericAbsAmounts.push(Math.abs(amtRes.value));
      }

      rowMeta.push({ rowNumber: rn, vendor: rawVendor, amount: amtRes.ok ? amtRes.value : NaN });

      if (!isExactDup) {
        var cleanRec = Object.create(null);
        for (var ch = 0; ch < parsed.headers.length; ch++) {
          var headerName = parsed.headers[ch];
          var val = rec[headerName];
          if (headerName === columns.date && dateRes.ok && dateRes.iso) cleanRec[headerName] = dateRes.iso;
          else if (headerName === columns.amount && amtRes.ok) cleanRec[headerName] = amtRes.value.toFixed(2);
          else if (headerName === columns.tax && rawTax !== "" && taxRes.ok) cleanRec[headerName] = taxRes.value.toFixed(2);
          else cleanRec[headerName] = sanitizeFormulaCell(val);
        }
        cleanRows.push(cleanRec);
      }
    }

    // Check 6: Statistical IQR outlier
    if (numericAbsAmounts.length >= 6) {
      var sorted = numericAbsAmounts.slice().sort(function (a, b) { return a - b; });
      var q1 = quantile(sorted, 0.25);
      var q3 = quantile(sorted, 0.75);
      var iqr = q3 - q1;
      var upperFence = iqr > 0 ? (q3 + 3.0 * iqr) : (q3 * 5.0);
      if (upperFence > 0) {
        for (var m = 0; m < rowMeta.length; m++) {
          var rm = rowMeta[m];
          if (!isNaN(rm.amount) && Math.abs(rm.amount) > upperFence) {
            pushIssue(
              "WARNING",
              "STATISTICAL_OUTLIER",
              rm.rowNumber,
              "Row " + rm.rowNumber + " amount (" + rm.amount.toFixed(2) + ") exceeds IQR outlier fence (" + upperFence.toFixed(2) + ").",
              { amount: rm.amount, threshold: Number(upperFence.toFixed(2)) }
            );
          }
        }
      }
    }

    var criticalCount = 0;
    var warningCount = 0;
    for (var x = 0; x < issues.length; x++) {
      if (issues[x].severity === "CRITICAL") criticalCount++;
      else warningCount++;
    }
    var healthScore = Math.max(0, Math.min(100, 100 - criticalCount * 12 - warningCount * 4));

    var totalsOut = {};
    var cKeys = Object.keys(currencyTotals);
    for (var ck = 0; ck < cKeys.length; ck++) {
      var k = cKeys[ck];
      totalsOut[k] = {
        rows: currencyTotals[k].rows,
        net: Number((currencyTotals[k].netCents / 100).toFixed(2)),
        tax: Number((currencyTotals[k].taxCents / 100).toFixed(2))
      };
    }

    return {
      meta: {
        delimiter: parsed.delimiter,
        headers: parsed.headers,
        detectedColumns: columns,
        totalRows: parsed.rows.length,
        cleanRowsCount: cleanRows.length
      },
      summary: {
        healthScore: healthScore,
        criticalCount: criticalCount,
        warningCount: warningCount,
        formulaCellCount: formulaCellCount,
        currencyTotals: totalsOut
      },
      issues: issues,
      cleanRows: cleanRows
    };
  }

  function escapeCsvCell(val, delimiter) {
    var s = String(val == null ? "" : val);
    if (s.indexOf('"') !== -1 || s.indexOf("\n") !== -1 || s.indexOf("\r") !== -1 || s.indexOf(delimiter) !== -1) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function exportCleanCsv(result) {
    var delim = (result.meta && result.meta.delimiter) || ",";
    var headers = (result.meta && result.meta.headers) || [];
    var lines = [headers.map(function (h) { return escapeCsvCell(sanitizeFormulaCell(h), delim); }).join(delim)];
    for (var i = 0; i < result.cleanRows.length; i++) {
      var rec = result.cleanRows[i];
      var cells = [];
      for (var h = 0; h < headers.length; h++) {
        cells.push(escapeCsvCell(rec[headers[h]], delim));
      }
      lines.push(cells.join(delim));
    }
    return "\uFEFF" + lines.join("\r\n");
  }

  globalScope.CsvAuditorSandboxCore = {
    PRESETS: PRESETS,
    parseCSV: parseCSV,
    parseCurrencyNumber: parseCurrencyNumber,
    isFormulaInjectionCell: isFormulaInjectionCell,
    sanitizeFormulaCell: sanitizeFormulaCell,
    runAudit: runAudit,
    exportCleanCsv: exportCleanCsv
  };
})(typeof window !== "undefined" ? window : globalThis);
