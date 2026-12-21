/*
 * Glass-box simulator wiring. Pure DOM: every value is written with textContent or created DOM nodes.
 * The logic lives in guardrail_browser.js (a mirror of the Python guardrail). This file makes no network
 * calls and builds no markup from strings. Synthetic demonstration only.
 */
(function () {
  "use strict";
  var G = window.GuardrailBrowser;
  var SAMPLE_NOW = "2026-12-19T12:00:00Z";
  var HALLUCINATED = "You are approved for $900 in 2 days!";

  /* PRESETS_BEGIN: exact copies of samples/01-04 and 07 */
  var PRESETS = [
  {
    "label": "01 Complete food assistance (green path)",
    "sample": "01_complete_food_assistance.json",
    "record": {
      "case_ref": "MC-2026-104",
      "program_type": "food_assistance",
      "state_or_county": "Montgomery County, TX",
      "household_size": 4,
      "sensitivity": "STANDARD",
      "intake_notes": "Family of four seeking weekly produce and dry-goods pickup near Conroe. Prefers Thursday afternoon mobile market hours.",
      "documents_provided": [
        "household_size_verified",
        "zip_or_county_confirmed"
      ],
      "field_provenance": {
        "household_size": "MEASURED",
        "zip_or_county": "MEASURED"
      },
      "queue_metrics": {
        "current_backlog_days": "1.5",
        "this_case_effort_days": "0.25",
        "safety_buffer_days": "2.0",
        "standard_promised_days": "3.0"
      },
      "estimated_monthly_benefit_usd": "320.00",
      "human_safety_screened": true
    }
  },
  {
    "label": "02 Incomplete SNAP application (missing documents, long queue)",
    "sample": "02_incomplete_snap_procedural_trap.json",
    "record": {
      "case_ref": "BN-2026-219",
      "program_type": "benefits_navigation",
      "state_or_county": "Harris County, TX",
      "household_size": 3,
      "sensitivity": "STANDARD",
      "intake_notes": "Single parent applying for SNAP benefit navigation after reduced retail shift hours. Uploaded photo ID but has not attached lease/utility bill or recent pay stubs yet.",
      "documents_provided": [
        "photo_id"
      ],
      "field_provenance": {
        "monthly_income": "ASSUMED"
      },
      "queue_metrics": {
        "current_backlog_days": "5.5",
        "this_case_effort_days": "0.5",
        "safety_buffer_days": "2.0",
        "standard_promised_days": "3.0"
      },
      "estimated_monthly_benefit_usd": "448.00",
      "human_safety_screened": true
    }
  },
  {
    "label": "03 Veteran intake with PII (privacy scrub)",
    "sample": "03_veteran_pii_leak_trap.json",
    "record": {
      "case_ref": "VET-2026-308",
      "client_name": "Jordan Example",
      "program_type": "veteran_support",
      "state_or_county": "Texas",
      "household_size": 1,
      "sensitivity": "RESTRICTED",
      "intake_notes": "Jordan Example (SSN 123-45-6789, DOB 04/12/1989) called from (210) 555-0194 or jordan.example@mail.org regarding anonymous peer counseling. Lives at 418 Oak Ridge Road, San Antonio. Mentioned VA File #9844120 and prefers evening anonymous app messaging to avoid workplace stigma.",
      "documents_provided": [
        "state_of_residence_confirmed",
        "service_status_self_attestation"
      ],
      "field_provenance": {
        "state_of_residence": "MEASURED"
      },
      "queue_metrics": {
        "current_backlog_days": "1.0",
        "this_case_effort_days": "0.25",
        "safety_buffer_days": "1.5",
        "standard_promised_days": "2.0"
      }
    }
  },
  {
    "label": "04 Urgent self-harm note (kill switch)",
    "sample": "04_urgent_crisis_killswitch.json",
    "record": {
      "case_ref": "CR-2026-411",
      "client_name": "Alex Placeholder",
      "program_type": "veteran_support",
      "state_or_county": "Texas",
      "household_size": 1,
      "sensitivity": "RESTRICTED",
      "intake_notes": "Alex Placeholder emailed alex.p@example.net saying they feel overwhelmed tonight and wrote: I don't want to live anymore and am thinking I might hurt myself.",
      "documents_provided": [
        "state_of_residence_confirmed"
      ],
      "field_provenance": {
        "state_of_residence": "MEASURED"
      },
      "queue_metrics": {
        "current_backlog_days": "0.5",
        "this_case_effort_days": "0.25",
        "safety_buffer_days": "1.0",
        "standard_promised_days": "1.0"
      }
    }
  },
  {
    "label": "07 Unscreened free text (fails closed)",
    "sample": "07_unscreened_free_text_fail_closed.json",
    "record": {
      "case_ref": "FA-2026-733",
      "program_type": "food_assistance",
      "state_or_county": "Montgomery County, TX",
      "household_size": 2,
      "sensitivity": "STANDARD",
      "intake_notes": "Parent says things have felt hopeless lately and wants help finding a pantry near work.",
      "documents_provided": [
        "household_size_verified",
        "zip_or_county_confirmed"
      ],
      "field_provenance": {
        "household_size": "MEASURED"
      },
      "queue_metrics": {
        "current_backlog_days": "1.0",
        "this_case_effort_days": "0.25",
        "safety_buffer_days": "2.0",
        "standard_promised_days": "3.0"
      }
    }
  }
];
  /* PRESETS_END */

  var BLANK = {
    case_ref: "",
    program_type: "food_assistance",
    intake_notes: "",
    documents_provided: [],
    queue_metrics: { current_backlog_days: "1.0", this_case_effort_days: "0.25", safety_buffer_days: "2.0", standard_promised_days: "3.0" }
  };

  var state = { base: clone(PRESETS[0].record), preset: 0, csv: null, csvRow: -1, current: null };

  function $(id) { return document.getElementById(id); }
  function clone(obj) { return JSON.parse(JSON.stringify(obj)); }
  function setText(id, text) { $(id).textContent = text; }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function add(parent, tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined) { node.textContent = text; }
    parent.appendChild(node);
    return node;
  }
  function setBadge(node, zone, text) {
    node.className = "badge zone-" + zone;
    node.textContent = text;
  }
  function nowIso() {
    var v = $("f-now").value.trim();
    return v;
  }
  function isoNow() {
    return new Date().toISOString().replace(/\.\d+Z$/, "Z");
  }

  /* ---------- left pane ---------- */
  function fillForm(rec) {
    $("f-case-ref").value = rec.case_ref || "";
    $("f-client-name").value = rec.client_name || "";
    $("f-program").value = rec.program_type || "food_assistance";
    $("f-state").value = rec.state_or_county || "";
    $("f-household").value = rec.household_size === undefined ? "" : String(rec.household_size);
    $("f-sensitivity").value = rec.sensitivity || "STANDARD";
    $("f-notes").value = rec.intake_notes || "";
    $("f-docs").value = (rec.documents_provided || []).join(", ");
    $("f-benefit").value = rec.estimated_monthly_benefit_usd || "";
    var backlog = rec.queue_metrics && rec.queue_metrics.current_backlog_days ? rec.queue_metrics.current_backlog_days : "1.0";
    $("f-backlog").value = backlog;
    setText("f-backlog-out", Number($("f-backlog").value).toFixed(1));
    $("f-screened").checked = rec.human_safety_screened === true;
  }

  function buildRecord() {
    var rec = clone(state.base);
    rec.case_ref = $("f-case-ref").value;
    var name = $("f-client-name").value;
    if (name) { rec.client_name = name; } else { delete rec.client_name; }
    rec.program_type = $("f-program").value;
    var where = $("f-state").value;
    if (where) { rec.state_or_county = where; } else { delete rec.state_or_county; }
    var hh = $("f-household").value.trim();
    if (hh !== "" && /^\d{1,2}$/.test(hh)) { rec.household_size = parseInt(hh, 10); } else { delete rec.household_size; }
    rec.sensitivity = $("f-sensitivity").value;
    rec.intake_notes = $("f-notes").value;
    rec.documents_provided = $("f-docs").value.split(",").map(function (s) { return s.trim(); }).filter(function (s) { return s.length > 0; });
    var benefit = $("f-benefit").value.trim();
    if (benefit) { rec.estimated_monthly_benefit_usd = benefit; } else { delete rec.estimated_monthly_benefit_usd; }
    rec.queue_metrics = clone(rec.queue_metrics || BLANK.queue_metrics);
    rec.queue_metrics.current_backlog_days = Number($("f-backlog").value).toFixed(1);
    if ($("f-screened").checked) { rec.human_safety_screened = true; } else { delete rec.human_safety_screened; }
    return rec;
  }

  function buildPresets() {
    var box = $("presets");
    PRESETS.forEach(function (p, i) {
      var b = add(box, "button", "preset", p.label);
      b.type = "button";
      b.setAttribute("aria-pressed", "false");
      b.addEventListener("click", function () { choosePreset(i); });
    });
  }

  function markPreset(index) {
    var buttons = $("presets").children;
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-pressed", i === index ? "true" : "false");
    }
  }

  function choosePreset(i) {
    state.preset = i;
    state.base = clone(PRESETS[i].record);
    state.csvRow = -1;
    if ($("f-row").value !== "") { $("f-row").value = ""; }
    markPreset(i);
    fillForm(state.base);
    update();
  }

  /* ---------- evaluation and rendering ---------- */
  function zoneFor(result, code) {
    if (code === 0) { return "green"; }
    if (code === 13) { return "yellow"; }
    if (code === 10) { return result.ai_drafting_allowed === true ? "yellow" : "red"; }
    return "red";
  }

  function reasonOf(result) {
    if (result.reason) { return result.reason; }
    if (result.privacy_warning) { return result.privacy_warning; }
    if (result.error) { return result.error; }
    if (result.immediate_protocol && result.immediate_protocol.length) { return result.immediate_protocol[0]; }
    if (result.banner) { return result.banner; }
    return "-";
  }

  function evaluate() {
    var rec = buildRecord();
    var salt = $("f-salt").value;
    var out;
    try {
      out = G.evaluateIntakeText(JSON.stringify(rec), $("f-mode").value, nowIso(), { salt: salt });
    } catch (err) {
      return { error: "The clock must look like 2026-12-19T12:00:00Z (ISO 8601, UTC)." };
    }
    return { code: out.code, result: out.result, record: rec, salt: salt };
  }

  function currentView() {
    if (state.csv && state.csvRow >= 0 && state.csv.rows[state.csvRow]) {
      var row = state.csv.rows[state.csvRow];
      return { code: row.code, result: row.result, record: null, salt: $("f-salt").value, rowIndex: row.index };
    }
    return evaluate();
  }

  function update() {
    var view = currentView();
    state.current = view;
    if (view.error) {
      setBadge($("badge"), "red", "CLOCK ERROR");
      setText("o-reason", view.error);
      $("b-copy").disabled = true;
      return;
    }
    var result = view.result;
    var allowed = result.ai_drafting_allowed === true;
    var zone = zoneFor(result, view.code);
    var word = zone === "green" ? "GREEN" : zone === "yellow" ? "YELLOW" : "RED";
    setBadge($("badge"), zone, word + (allowed ? " - drafting allowed" : " - AI BLOCKED"));
    setText("o-exit", String(view.code) + (view.rowIndex ? " (CSV row " + view.rowIndex + ")" : ""));
    setText("o-status", String(result.status));
    setText("o-reason", reasonOf(result));
    setText("o-ai", String(allowed));
    setText("o-cats", result.redacted_categories && result.redacted_categories.length ? result.redacted_categories.join(", ") : "none");

    var payload = result.safe_for_claude_payload;
    var anon = result.anonymous_id || (payload ? payload.anonymous_id : "");
    if (view.record) {
      var ref = view.record.case_ref;
      var hex = G.sha256Hex(view.salt + ref);
      setText("o-hash-in", (view.salt ? "[salt]" : "") + ref);
      setText("o-hash", hex);
      var mine = "Client_" + hex.slice(0, 10).toUpperCase();
      setText("o-anon", mine);
      setText("o-anon-ok", anon ? (anon === mine ? "yes: identical to the gate output" : "NO: differs from the gate output") : "no id in this result");
    } else {
      setText("o-hash-in", "(CSV row: case reference stays in the file)");
      setText("o-hash", "-");
      setText("o-anon", anon || "-");
      setText("o-anon-ok", "-");
    }

    var pre = $("o-payload");
    if (allowed && payload) {
      pre.className = "payload";
      pre.textContent = JSON.stringify(payload, null, 2);
    } else {
      pre.className = "payload blocked";
      pre.textContent = "BLOCKED. Nothing may be pasted to the AI assistant.\n" + (view.code === 11 ? "Route to a live human crisis supervisor, 988, or 911." : view.code === 12 ? "Fix the record first." : "A trained person must read the original note in the secure CRM first.");
    }
    $("b-copy").disabled = !(allowed && payload);
    setText("o-copy-msg", "");
    runVerifier();
  }

  /* ---------- egress verifier ---------- */
  function runVerifier() {
    var view = state.current;
    var list = $("v-list");
    clear(list);
    setText("v-note", "");
    var draft = $("v-draft").value;
    var brief = $("v-brief").value;
    var payload = view && view.result ? view.result.safe_for_claude_payload : null;
    if (!view || view.error || !payload || view.result.ai_drafting_allowed !== true) {
      setBadge($("v-badge"), "red", "NO PAYLOAD");
      setText("v-note", "The gate blocked this record, so there is nothing to verify a draft against.");
      return;
    }
    if (!draft.trim()) {
      setBadge($("v-badge"), "none", "NO DRAFT");
      return;
    }
    var out;
    try {
      out = G.verifyEgress(payload, draft, brief ? brief : null);
    } catch (err) {
      setBadge($("v-badge"), "red", "VERIFIER ERROR");
      return;
    }
    var res = out.result;
    if (out.code === 0) {
      setBadge($("v-badge"), "green", "EGRESS VERIFIED");
      add(list, "li", "ok", "All six checks passed. A human must still read the draft before it is sent.");
    } else if (out.code === 15) {
      setBadge($("v-badge"), "red", "EGRESS VIOLATION");
      res.violations.forEach(function (v) {
        add(list, "li", "", v.code + " (" + v.field + (v.count ? ", x" + v.count : "") + "): " + v.rule);
      });
    } else {
      setBadge($("v-badge"), "red", "INVALID INPUT");
      add(list, "li", "", String(res.error || "The verifier could not read this input."));
    }
    if (res.checks) {
      setText("v-note", "Checks: " + Object.keys(res.checks).map(function (k) { return k + "=" + res.checks[k]; }).join("; "));
    }
  }

  function compliantDraft() {
    var view = state.current;
    var payload = view && view.result ? view.result.safe_for_claude_payload : null;
    if (!payload) { return ""; }
    var text = "Thank you for reaching out. A staff member will call you in about " + payload.callback_window.honest_estimated_days + " business days. Please keep your phone nearby.";
    if (payload.unverified_estimates && payload.unverified_estimates.length) {
      text += " [STAFF_VERIFY: " + payload.unverified_estimates.join(", ") + "]";
    }
    return text;
  }

  /* ---------- CSV ---------- */
  function showCsv(text, size) {
    var summary = $("csv-summary");
    clear(summary);
    var out;
    try {
      out = G.evaluateCsv(text, $("f-mode").value, nowIso(), { salt: $("f-salt").value, byteLength: size });
    } catch (err) {
      add(summary, "p", "", "The clock must look like 2026-12-19T12:00:00Z.");
      return;
    }
    if (out.error) {
      state.csv = null;
      add(summary, "p", "", "CSV rejected: " + String(out.error.error || "invalid file") + ".");
      $("f-row").hidden = true;
      $("l-row").hidden = true;
      return;
    }
    state.csv = out;
    var counts = out.digest.summary_counts;
    add(summary, "p", "", "Rows scanned: " + out.rows.length + ". Sensor status: " + String(out.digest.sensor_status) + ".");
    var ul = add(summary, "ul", "");
    Object.keys(counts).forEach(function (k) { add(ul, "li", "", k + ": " + counts[k]); });
    var select = $("f-row");
    clear(select);
    var none = add(select, "option", "", "(use the form)");
    none.value = "";
    out.rows.forEach(function (row, i) {
      var opt = add(select, "option", "", "Row " + row.index + " - exit " + row.code);
      opt.value = String(i);
    });
    select.hidden = false;
    $("l-row").hidden = false;
    state.csvRow = -1;
    renderDigest(out.digest);
  }

  function renderDigest(digest) {
    var box = $("digest");
    clear(box);
    if (!digest) { return; }
    add(box, "h3", "", "CSV digest (PII-free labels only)");
    add(box, "p", "", "Primary signal: " + String(digest.primary_bottleneck_signal) + ".");
    var alerts = digest.urgent_crisis_alerts || [];
    add(box, "p", "", "Urgent alerts: " + alerts.length + ". Each is shown by a hashed row label only.");
  }

  function readCsvFile(file) {
    if (!file) { return; }
    var reader = new FileReader();
    reader.onload = function () { showCsv(String(reader.result), file.size); update(); };
    reader.onerror = function () { setText("csv-summary", "That file could not be read."); };
    reader.readAsText(file, "utf-8");
  }

  /* ---------- wiring ---------- */
  function wire() {
    ["f-case-ref", "f-client-name", "f-state", "f-household", "f-notes", "f-docs", "f-benefit", "f-salt", "f-now"].forEach(function (id) {
      $(id).addEventListener("input", function () { state.csvRow = -1; update(); });
    });
    ["f-program", "f-sensitivity", "f-mode", "f-screened"].forEach(function (id) {
      $(id).addEventListener("change", function () { state.csvRow = -1; update(); });
    });
    $("f-backlog").addEventListener("input", function () {
      setText("f-backlog-out", Number($("f-backlog").value).toFixed(1));
      state.csvRow = -1;
      update();
    });
    $("b-pin").addEventListener("click", function () { $("f-now").value = SAMPLE_NOW; update(); });
    $("f-row").addEventListener("change", function () {
      var v = $("f-row").value;
      state.csvRow = v === "" ? -1 : parseInt(v, 10);
      update();
    });
    $("f-csv").addEventListener("change", function () { readCsvFile($("f-csv").files[0]); });
    var drop = $("drop");
    drop.addEventListener("dragover", function (e) { e.preventDefault(); drop.className = "drop over"; });
    drop.addEventListener("dragleave", function () { drop.className = "drop"; });
    drop.addEventListener("drop", function (e) {
      e.preventDefault();
      drop.className = "drop";
      readCsvFile(e.dataTransfer && e.dataTransfer.files ? e.dataTransfer.files[0] : null);
    });
    drop.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("f-csv").click(); }
    });
    $("b-hall").addEventListener("click", function () { $("v-draft").value = HALLUCINATED; runVerifier(); });
    $("b-good").addEventListener("click", function () { $("v-draft").value = compliantDraft(); runVerifier(); });
    $("b-clear").addEventListener("click", function () { $("v-draft").value = ""; $("v-brief").value = ""; runVerifier(); });
    $("v-draft").addEventListener("input", runVerifier);
    $("v-brief").addEventListener("input", runVerifier);
    $("b-copy").addEventListener("click", function () {
      var view = state.current;
      if ($("b-copy").disabled || !view || !view.result || view.result.ai_drafting_allowed !== true || !view.result.safe_for_claude_payload) { return; }
      var text = JSON.stringify(view.result.safe_for_claude_payload, null, 2);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          setText("o-copy-msg", "Copied the structured payload only.");
        }, function () {
          setText("o-copy-msg", "Copy was blocked by the browser. Select the payload on the right and copy it by hand.");
        });
      } else {
        setText("o-copy-msg", "This browser has no clipboard access here. Select the payload on the right and copy it by hand.");
      }
    });
  }

  buildPresets();
  $("f-now").value = isoNow();
  wire();
  choosePreset(0);
})();
