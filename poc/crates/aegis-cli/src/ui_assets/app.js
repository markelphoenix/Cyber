(function () {
  "use strict";

  const SAMPLE_PHISH_EMAIL = [
    "From: ceo@acme.internal",
    "Reply-To: wire-approvals@evil-lookalike.example",
    "To: ap@acme.internal",
    "Subject: URGENT wire transfer authorization needed",
    "Message-ID: <phish-2026-12-05@evil.example>",
    "Authentication-Results: mx.acme.internal; spf=fail; dkim=fail; dmarc=fail",
    "",
    "Please sign in immediately to authorize today's urgent vendor wire:",
    "https://microsoft.com/devicelogin",
    ""
  ].join("\r\n");

  const SAMPLE_CLEAN_EMAIL = [
    "From: ops-digest@acme.internal",
    "To: team@acme.internal",
    "Subject: Weekly maintenance window completed",
    "Message-ID: <clean-2026-12-05@acme.internal>",
    "Authentication-Results: mx.acme.internal; spf=pass; dkim=pass; dmarc=pass",
    "",
    "All routine updates completed with zero downtime.",
    "Status page: https://status.acme.internal/summary",
    ""
  ].join("\r\n");

  const ROE_PRESETS = {
    valid_dev: {
      adapter: "atomic-red-team/v1",
      cidr: "10.42.16.0/24",
      ring: "dev",
      mode: "fix_and_prove",
      approvers: "1",
      l0l2: true,
      tamper: false,
      byoAgpl: false
    },
    ot_deny: {
      adapter: "atomic-red-team/v1",
      cidr: "10.42.16.0/24",
      ring: "ot-critical",
      mode: "read_only_probe",
      approvers: "2",
      l0l2: true,
      tamper: false,
      byoAgpl: false
    },
    imds_deny: {
      adapter: "atomic-red-team/v1",
      cidr: "169.254.169.254/32",
      ring: "dev",
      mode: "read_only_probe",
      approvers: "1",
      l0l2: true,
      tamper: false,
      byoAgpl: false
    },
    nat64_deny: {
      adapter: "atomic-red-team/v1",
      cidr: "64:ff9b::169.254.169.254/128",
      ring: "dev",
      mode: "read_only_probe",
      approvers: "1",
      l0l2: true,
      tamper: false,
      byoAgpl: false
    },
    scopeweaver: {
      adapter: "cskwork/scopeweaver/v0.9.6",
      cidr: "10.42.16.0/24",
      ring: "dev",
      mode: "read_only_probe",
      approvers: "1",
      l0l2: true,
      tamper: false,
      byoAgpl: true
    },
    prod_quorum: {
      adapter: "atomic-red-team/v1",
      cidr: "10.42.16.0/24",
      ring: "prod",
      mode: "fix_and_prove",
      approvers: "1",
      l0l2: true,
      tamper: false,
      byoAgpl: false
    },
    tampered_sig: {
      adapter: "atomic-red-team/v1",
      cidr: "10.42.16.0/24",
      ring: "dev",
      mode: "fix_and_prove",
      approvers: "1",
      l0l2: true,
      tamper: true,
      byoAgpl: false
    }
  };

  let cachedState = null;
  let cachedMerkle = null;

  function $(id) {
    return document.getElementById(id);
  }

  function clearEl(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function shortDigest(d) {
    if (!d) return "—";
    if (d.length <= 24) return d;
    return d.slice(0, 18) + "..." + d.slice(-6);
  }

  function showToast(message, kind) {
    const region = $("toast-region");
    const t = el("div", "toast " + (kind || ""), message);
    region.appendChild(t);
    setTimeout(function () {
      if (t.parentNode) t.parentNode.removeChild(t);
    }, 4200);
  }

  async function parseResponseBody(resp) {
    const text = await resp.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch (_) {
      return { error: text.trim() || "HTTP " + resp.status };
    }
  }

  async function apiGet(path) {
    const resp = await fetch(path, {
      method: "GET",
      headers: { Accept: "application/json" }
    });
    const data = await parseResponseBody(resp);
    return { ok: resp.ok, status: resp.status, data: data };
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify(payload || {})
    });
    const data = await parseResponseBody(resp);
    return { ok: resp.ok, status: resp.status, data: data };
  }

  function switchView(viewName) {
    const map = {
      autopilot: ["tab-autopilot", "view-autopilot"],
      guided: ["tab-guided", "view-guided"],
      secops: ["tab-secops", "view-secops"]
    };
    Object.keys(map).forEach(function (k) {
      const tab = $(map[k][0]);
      const panel = $(map[k][1]);
      const active = k === viewName;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
      panel.hidden = !active;
      panel.classList.toggle("active", active);
    });
    if (viewName === "secops") {
      loadMerkle();
    }
  }

  function renderHealth(state) {
    const h = state.health;
    $("health-score").textContent = String(h.score);
    const circumference = 2 * Math.PI * 50;
    const offset = circumference * (1 - Math.max(0, Math.min(100, h.score)) / 100);
    const ring = $("health-ring");
    ring.setAttribute("stroke-dashoffset", offset.toFixed(2));
    ring.classList.remove("warn", "danger");
    const lbl = $("health-label");
    lbl.className = "pill";
    if (h.score >= 85) {
      lbl.classList.add("pill-ok");
    } else if (h.score >= 65) {
      ring.classList.add("warn");
      lbl.classList.add("pill-warn");
    } else {
      ring.classList.add("danger");
      lbl.classList.add("pill-danger");
    }
    lbl.textContent = h.label;
    $("active-preset-pill").textContent = state.preset.preset_name;
    $("health-plain-summary").textContent = h.plain_summary;
    $("autopilot-status-line").textContent = state.progressive_status.autopilot;
    $("kpi-enforced").textContent = String(h.enforced_rules);
    $("kpi-simulated").textContent = String(h.simulated_rules);
    $("kpi-audit-count").textContent = String(state.merkle_summary.tree_size);
    $("kpi-exceptions").textContent = String(state.exceptions.length);

    const chip = $("chip-chain");
    chip.className = h.chain_valid ? "pill pill-ok" : "pill pill-danger";
    chip.textContent = h.chain_valid
      ? "Audit Valid (" + state.merkle_summary.tree_size + ")"
      : "Audit Tampered";
  }

  function renderActionCards(state) {
    const list = $("action-cards-list");
    clearEl(list);
    const items = state.action_cards || [];
    $("cards-count-badge").textContent = items.length + " cards";

    items.forEach(function (item) {
      const c = item.card;
      const restored = !item.can_undo;
      const box = el(
        "article",
        "action-card" +
          (c.severity === "CRITICAL" ? " sev-critical" : "") +
          (restored ? " restored" : "")
      );

      const top = el("div", "action-card-top");
      const badges = el("div", "action-card-badges");
      const sevClass =
        c.severity === "CRITICAL"
          ? "pill pill-danger"
          : c.severity === "HIGH"
          ? "pill pill-warn"
          : "pill pill-neutral";
      badges.appendChild(el("span", sevClass, c.severity));
      badges.appendChild(
        el(
          "span",
          restored ? "pill pill-ok" : "pill pill-accent",
          restored ? "Monitoring Mode (SIMULATE)" : "Auto-Paused (ENFORCE)"
        )
      );
      badges.appendChild(
        el("span", "pill pill-neutral", "SLA < " + (c.undo_action.rollback_sla_ms / 1000).toFixed(0) + "s")
      );
      top.appendChild(badges);
      top.appendChild(el("span", "footnote mono", c.card_id));
      box.appendChild(top);

      box.appendChild(el("div", "action-card-title", c.headline));
      box.appendChild(el("div", "action-card-summary", c.plain_summary));

      if (restored) {
        const receipt = el("div", "receipt-box");
        const ms = item.last_rollback_elapsed_ms !== null ? item.last_rollback_elapsed_ms + " ms" : "< 2000 ms";
        receipt.appendChild(
          el(
            "div",
            "",
            "Restored to monitoring mode in " + ms + " (rule " + item.rule_id + " -> SIMULATE)."
          )
        );
        if (item.undone_reason) {
          receipt.appendChild(el("div", "", "Reason logged: " + item.undone_reason));
        }
        if (item.last_merkle_entry_id) {
          receipt.appendChild(
            el(
              "div",
              "mono",
              "Signed audit entry: " + item.last_merkle_entry_id + " | receipt " + shortDigest(item.last_audit_digest)
            )
          );
        }
        box.appendChild(receipt);
      } else {
        const row = el("div", "undo-row");
        const input = document.createElement("input");
        input.type = "text";
        input.placeholder = "Plain-English reason for audit log (required)...";
        input.value = "Verified legitimate business activity";
        input.setAttribute("aria-label", "Undo reason for " + c.card_id);

        const btn = el("button", "btn btn-undo", c.undo_action.label);
        btn.type = "button";
        btn.addEventListener("click", async function () {
          const reason = input.value.trim();
          if (!reason) {
            showToast("Please enter a brief plain-English reason before Undo.", "error");
            input.focus();
            return;
          }
          btn.disabled = true;
          try {
            const res = await apiPost("/api/action-cards/" + encodeURIComponent(c.card_id) + "/undo", {
              reason: reason
            });
            if (!res.ok) {
              showToast("Undo failed: " + (res.data.error || res.status), "error");
              btn.disabled = false;
              return;
            }
            showToast(
              "Rolled back in " +
                res.data.receipt.rollback.elapsed_ms +
                " ms — dual-signed audit entry " +
                res.data.merkle_entry_id +
                " saved.",
              "ok"
            );
            await refreshAll();
          } catch (err) {
            showToast("Network error during Undo: " + err.message, "error");
            btn.disabled = false;
          }
        });
        row.appendChild(input);
        row.appendChild(btn);
        box.appendChild(row);
        box.appendChild(
          el(
            "div",
            "footnote",
            "Exception expires after " +
              c.undo_action.default_exception_ttl_hours +
              "h · Auto-escalates to responder after " +
              c.escalation.mdr_auto_escalate_after_minutes +
              "m if unreviewed."
          )
        );
      }

      list.appendChild(box);
    });
  }

  function renderCbomAutopilot(state) {
    const s = state.cbom.summary;
    const pct = Math.round(s.quantum_safe_priority_pct);
    $("cbom-pct").textContent = pct + "%";
    $("cbom-pct-bar").style.width = Math.max(0, Math.min(100, pct)) + "%";
    $("cbom-you-count").textContent = String(s.you_control_count);
    $("cbom-you-act").textContent = s.you_control_act_now + " need action now";
    $("cbom-vendor-count").textContent = String(s.vendor_managed_count);
    $("cbom-vendor-act").textContent = s.vendor_managed_act_now + " waiting on vendor";
    const ephCount = s.ephemeral_hidden_count;
    $("cbom-ephemeral-note").textContent =
      ephCount +
      " short-lived auto-renewing " +
      (ephCount === 1 ? "certificate" : "certificates") +
      " hidden from priority clutter (timeline evaluated at " +
      state.cbom.t_now_year +
      ").";
  }

  function updateSpendLadderPreview(cap, spent, grace) {
    $("val-cap").textContent = "$" + cap;
    $("val-spent").textContent = "$" + spent;
    $("val-grace").textContent = "$" + grace;
    const util = cap > 0 ? (spent / cap) * 100 : 0;
    let tier = "FullCascade";
    let label = "Full Cascade";
    let badgeClass = "pill pill-ok";
    if (spent * 5 < cap * 4) {
      tier = "FullCascade";
      label = "Full Cascade";
      badgeClass = "pill pill-ok";
    } else if (spent < cap) {
      tier = "WarningThresholdCascade";
      label = "80% Warning";
      badgeClass = "pill pill-warn";
    } else if (grace > 0) {
      tier = "FastModelOnly";
      label = "Fast Model Grace";
      badgeClass = "pill pill-warn";
    } else {
      tier = "TierADeterministicOnly";
      label = "Hard Stop: Rules Only";
      badgeClass = "pill pill-danger";
    }
    const badge = $("spend-tier-badge");
    badge.className = badgeClass;
    badge.textContent = label;
    $("spend-util-note").textContent =
      "Utilization: " + util.toFixed(1) + "% · Drops or closes alerts: NEVER";

    document.querySelectorAll("#spend-ladder .ladder-step").forEach(function (step) {
      step.classList.remove("active", "active-warn", "active-danger");
      if (step.dataset.tier === tier) {
        if (tier === "FullCascade") step.classList.add("active");
        else if (tier === "TierADeterministicOnly") step.classList.add("active-danger");
        else step.classList.add("active-warn");
      }
    });
  }

  function syncSliderValue(id, value, baseMax) {
    const input = $(id);
    const rounded = Math.round(value);
    const neededMax = Math.max(baseMax, rounded);
    input.max = String(neededMax);
    input.value = String(rounded);
  }

  function renderSpendCap(state) {
    const sc = state.spend_cap;
    syncSliderValue("slider-cap", sc.monthly_cap_usd, 500);
    syncSliderValue("slider-spent", sc.spent_usd, 500);
    syncSliderValue("slider-grace", sc.fast_model_grace_remaining_usd, 50);
    updateSpendLadderPreview(sc.monthly_cap_usd, sc.spent_usd, sc.fast_model_grace_remaining_usd);
  }

  function renderWizard(state) {
    const sel = state.wizard_selection;
    $("wiz-industry").value = sel.industry;
    $("wiz-cloud").value = sel.cloud_stack;
    $("wiz-comfort").value = sel.automation;

    const p = state.preset;
    const wrap = $("wizard-bundle-summary");
    clearEl(wrap);
    wrap.appendChild(el("span", "pill pill-accent", "Preset: " + p.preset_name));
    wrap.appendChild(el("span", "pill pill-ok", "Backup lock extension: ON"));
    wrap.appendChild(el("span", "pill pill-ok", "Industrial safety lock: PASSIVE"));
    wrap.appendChild(
      el("span", "pill pill-neutral", "Default AI cap: $" + p.default_monthly_llm_cap_usd + "/mo")
    );
    wrap.appendChild(
      el("span", "pill pill-neutral", "Mosca target year: " + p.mosca_default_deadline_year + " (X=" + p.mosca_default_x_years + "y)")
    );
    if (p.strict_vrl_phi_tokenization) {
      wrap.appendChild(el("span", "pill pill-warn", "Strict Health Privacy Masking: ON"));
    }
    if (p.require_dual_party_quorum) {
      wrap.appendChild(el("span", "pill pill-warn", "Two-Person Approval: REQUIRED"));
    }
    (p.compliance_tags || []).forEach(function (tag) {
      wrap.appendChild(el("span", "pill pill-neutral", tag));
    });
  }

  function renderAofSignals(state) {
    const list = $("aof-list");
    clearEl(list);
    const sigs = state.aof_detections || [];
    $("aof-count-badge").textContent = sigs.length + " signals";
    if (!sigs.length) {
      list.appendChild(el("p", "muted", "No hostile AOF behavioral patterns detected."));
      return;
    }
    sigs.forEach(function (s) {
      const isCrit = s.signal_family === "decoy_and_cognitive_tarpit_contact";
      const box = el("div", "aof-item" + (isCrit ? " critical" : ""));
      const row = el("div", "row-between");
      row.appendChild(el("strong", "mono", s.signal_family));
      row.appendChild(el("span", isCrit ? "pill pill-danger" : "pill pill-warn", s.source_key));
      box.appendChild(row);
      box.appendChild(
        el("div", "footnote mono", "Evidence UIDs: " + (s.evidence_event_uids || []).join(", "))
      );
      list.appendChild(box);
    });
  }

  function renderCbomTable(state) {
    const tbody = $("cbom-tbody");
    clearEl(tbody);
    (state.cbom.scored_assets || []).forEach(function (item) {
      const tr = document.createElement("tr");
      const o = item.observation;
      const m = item.mosca;
      tr.appendChild(el("td", "", o.name));
      tr.appendChild(el("td", "mono", o.source_feed));
      tr.appendChild(el("td", "mono", o.algorithm));
      tr.appendChild(el("td", "", o.ownership === "you_control" ? "You Control" : "Vendor Managed"));
      tr.appendChild(el("td", "mono", m.margin_years.toFixed(2) + " (" + m.formula + ")"));
      const bCell = document.createElement("td");
      let bClass;
      let bText;
      let bTitle = "";
      if (o.is_quantum_safe) {
        bClass = "pill pill-ok";
        bText = "quantum_safe";
        bTitle = "Already quantum-safe (Mosca timeline bucket: " + m.bucket + ")";
      } else if (m.bucket === "act_now") {
        bClass = "pill pill-danger";
        bText = m.bucket;
      } else if (m.bucket === "plan") {
        bClass = "pill pill-warn";
        bText = m.bucket;
      } else if (m.bucket === "ephemeral") {
        bClass = "pill pill-neutral";
        bText = m.bucket;
      } else {
        bClass = "pill pill-ok";
        bText = m.bucket;
      }
      const bPill = el("span", bClass, bText);
      if (bTitle) bPill.title = bTitle;
      bCell.appendChild(bPill);
      tr.appendChild(bCell);
      tbody.appendChild(tr);
    });
  }

  function renderOcsfTable(state) {
    const tbody = $("ocsf-tbody");
    clearEl(tbody);
    const q = ($("ocsf-filter-text").value || "").trim().toLowerCase();
    const cls = $("ocsf-filter-class").value;
    const rows = (state.ocsf_events || []).filter(function (ev) {
      if (cls && String(ev.class_uid) !== cls) return false;
      if (!q) return true;
      const hay = [
        ev.event_uid,
        ev.asset_uid,
        ev.src_ip,
        ev.action,
        ev.severity,
        ev.summary,
        ev.tool_name || "",
        ev.ja4 || ""
      ]
        .join(" ")
        .toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    rows.forEach(function (ev) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "mono", ev.event_uid));
      tr.appendChild(el("td", "mono", ev.class_uid));
      const sc = document.createElement("td");
      const sevClass =
        ev.severity === "CRITICAL"
          ? "pill pill-danger"
          : ev.severity === "HIGH"
          ? "pill pill-warn"
          : "pill pill-neutral";
      sc.appendChild(el("span", sevClass, ev.severity));
      tr.appendChild(sc);
      tr.appendChild(el("td", "mono", ev.asset_uid));
      tr.appendChild(el("td", "mono", ev.src_ip));
      tr.appendChild(el("td", "mono", ev.action));
      tr.appendChild(
        el("td", "mono", ev.tool_name ? ev.tool_name : ev.http_status ? "HTTP " + ev.http_status : "—")
      );
      tr.appendChild(el("td", "", ev.summary));
      tbody.appendChild(tr);
    });
  }

  async function loadMerkle() {
    const res = await apiGet("/api/merkle");
    if (!res.ok) return;
    cachedMerkle = res.data;
    const meta = $("merkle-meta");
    meta.textContent =
      "tree_size=" +
      res.data.tree_size +
      " | status=" +
      (res.data.chain_valid ? "VALID" : "CORRUPT: " + res.data.chain_error) +
      " | root_digest=" +
      (res.data.root_digest || "none");

    const tbody = $("merkle-tbody");
    clearEl(tbody);
    (res.data.entries || []).forEach(function (e) {
      const tr = document.createElement("tr");
      tr.className = "clickable";
      tr.appendChild(el("td", "mono", e.leaf_index));
      tr.appendChild(el("td", "mono", e.entry_id));
      tr.appendChild(el("td", "mono", e.timestamp_utc));
      tr.appendChild(el("td", "mono", e.sub));
      tr.appendChild(el("td", "mono", e.mcp_method + " · " + e.tool_name));
      const dc = document.createElement("td");
      dc.appendChild(
        el("span", e.decision === "deny" ? "pill pill-danger" : "pill pill-ok", e.decision)
      );
      tr.appendChild(dc);
      tr.appendChild(
        el("td", "mono", "Ed:" + e.ed25519_sig_bytes + "B + ML-DSA:" + e.mldsa65_sig_bytes + "B")
      );
      tr.appendChild(el("td", "mono", shortDigest(e.leaf_digest)));
      tr.addEventListener("click", function () {
        $("merkle-entry-json").textContent = JSON.stringify(e.raw, null, 2);
        $("merkle-json-drawer").open = true;
      });
      tbody.appendChild(tr);
    });
  }

  async function runReplay() {
    const clsVal = $("replay-class").value;
    const httpVal = $("replay-http").value.trim();
    const payload = {
      contains: $("replay-contains").value,
      class_uid: clsVal ? Number(clsVal) : null,
      min_http_error_status: httpVal ? Number(httpVal) : null,
      tool_name: $("replay-tool").value.trim() || null
    };
    const res = await apiPost("/api/replay", payload);
    const out = $("replay-output");
    clearEl(out);
    if (!res.ok) {
      out.className = "result-panel danger";
      out.textContent = "Replay error: " + (res.data.error || res.status);
      return;
    }
    const m = res.data.metrics;
    out.className = "result-panel " + (res.data.g2_prod_ceiling_pass ? "ok" : "warn");
    const hdr = el("div", "row-between");
    hdr.appendChild(el("strong", "", "Replay Impact Preview"));
    const badges = el("div", "action-card-badges");
    badges.appendChild(
      el(
        "span",
        res.data.g2_prod_ceiling_pass ? "pill pill-ok" : "pill pill-danger",
        "Prod G2 (<=0.01% FP): " + (res.data.g2_prod_ceiling_pass ? "PASS" : "FAIL")
      )
    );
    badges.appendChild(
      el(
        "span",
        res.data.g2_smb_ceiling_pass ? "pill pill-ok" : "pill pill-danger",
        "SMB G2 (<=0.1% FP): " + (res.data.g2_smb_ceiling_pass ? "PASS" : "FAIL")
      )
    );
    hdr.appendChild(badges);
    out.appendChild(hdr);

    const grid = el("div", "metric-grid");
    [
      ["Window Events", m.total_events_in_window],
      ["Matched", m.matched_events],
      ["Benign Matched", m.benign_matched_events],
      ["Unique Assets", m.unique_assets],
      ["Est. FP Rate", (m.est_fp_rate * 100).toFixed(3) + "%"],
      ["CPU us/event", m.cpu_cost_us_per_event.toFixed(2)]
    ].forEach(function (pair) {
      const cell = el("div", "metric-cell");
      cell.appendChild(el("div", "k", pair[0]));
      cell.appendChild(el("div", "v", pair[1]));
      grid.appendChild(cell);
    });
    out.appendChild(grid);
  }

  async function runEmailScan() {
    const raw = $("email-raw").value;
    const res = await apiPost("/api/scan-email", { raw_email: raw });
    const out = $("email-output");
    clearEl(out);
    if (!res.ok) {
      out.className = "result-panel danger";
      out.textContent = "Scan error: " + (res.data.error || res.status);
      return;
    }
    const r = res.data.report;
    const tone = r.action === "quarantine" ? "danger" : r.action === "banner_warn" ? "warn" : "ok";
    out.className = "result-panel " + tone;
    const top = el("div", "row-between");
    top.appendChild(
      el("span", "pill pill-" + tone, "Action: " + String(r.action).toUpperCase())
    );
    top.appendChild(
      el("span", "mono", "Risk score: " + r.risk_score + " | DMARC Grade: " + r.dmarc_grade)
    );
    out.appendChild(top);
    out.appendChild(
      el(
        "div",
        "footnote mono",
        "Auth: SPF=" +
          r.auth_posture.spf +
          " DKIM=" +
          r.auth_posture.dkim +
          " DMARC=" +
          r.auth_posture.dmarc +
          " ARC=" +
          r.auth_posture.arc
      )
    );
    out.appendChild(
      el(
        "div",
        "footnote",
        "Triggered rules: " +
          (r.triggered_rules && r.triggered_rules.length ? r.triggered_rules.join(", ") : "none")
      )
    );
    if (r.extracted_urls && r.extracted_urls.length) {
      out.appendChild(el("div", "footnote mono", "URLs: " + r.extracted_urls.join(" · ")));
    }
    out.appendChild(el("div", "footnote mono", "Body SHA-256: " + shortDigest(r.body_sha256)));
  }

  async function runCveCheck() {
    const res = await apiPost("/api/check-cve", {
      package: $("cve-pkg").value,
      version: $("cve-ver").value
    });
    const out = $("cve-output");
    clearEl(out);
    const d = res.data;
    if (d.status === "ok") {
      out.className = "result-panel ok";
      out.appendChild(el("span", "pill pill-ok", "SAFE / OK"));
      out.appendChild(el("div", "footnote", d.package + " " + d.version + " — " + d.message));
    } else if (d.status === "vulnerable") {
      out.className = "result-panel danger";
      out.appendChild(el("span", "pill pill-danger", "VULNERABLE — " + d.cve));
      out.appendChild(
        el(
          "div",
          "footnote mono",
          d.package + " installed=" + d.installed + " < minimum safe floor=" + d.minimum
        )
      );
    } else {
      out.className = "result-panel warn";
      out.appendChild(el("span", "pill pill-warn", "FAIL-CLOSED: INVALID VERSION"));
      out.appendChild(el("div", "footnote", d.error || "Invalid input"));
    }
  }

  async function runRoeCheck() {
    const payload = {
      engine_adapter: $("roe-adapter").value,
      cidr: $("roe-cidr").value,
      asset_rings: [$("roe-ring").value],
      mode: $("roe-mode").value,
      approver_count: Number($("roe-approvers").value),
      include_l0_l2_hard_deny: $("roe-l0-l2").checked,
      tamper_webauthn_signature: $("roe-tamper").checked,
      allow_single_tenant_byo_agpl: $("roe-byo-agpl").checked
    };
    const res = await apiPost("/api/validate-roe", payload);
    const out = $("roe-output");
    clearEl(out);
    const d = res.data;
    if (d.admitted) {
      out.className = "result-panel ok";
      out.appendChild(el("span", "pill pill-ok", "ADMITTED"));
      out.appendChild(
        el(
          "div",
          "footnote mono",
          "verified_approvers=" +
            d.verified_approvers +
            " | dual_quorum=" +
            d.requires_dual_quorum +
            " | action_hash=" +
            shortDigest(d.action_hash)
        )
      );
    } else {
      out.className = "result-panel danger";
      out.appendChild(
        el("span", "pill pill-danger", "DENIED · " + (d.error_category || "rejected"))
      );
      out.appendChild(el("div", "footnote", d.error || "Denied by ROE admission gate"));
      if (d.action_hash) {
        out.appendChild(el("div", "footnote mono", "action_hash=" + shortDigest(d.action_hash)));
      }
    }
  }

  async function refreshAll() {
    const res = await apiGet("/api/state");
    if (!res.ok) {
      showToast("Failed to load console state: " + res.status, "error");
      return;
    }
    cachedState = res.data;
    renderHealth(cachedState);
    renderActionCards(cachedState);
    renderCbomAutopilot(cachedState);
    renderSpendCap(cachedState);
    renderWizard(cachedState);
    $("guided-status-banner").textContent = cachedState.progressive_status.guided_operator;
    $("secops-status-banner").textContent = cachedState.progressive_status.secops_power;
    renderAofSignals(cachedState);
    renderCbomTable(cachedState);
    renderOcsfTable(cachedState);
    await loadMerkle();
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchView(btn.dataset.view);
      });
    });

    ["slider-cap", "slider-spent", "slider-grace"].forEach(function (id) {
      $(id).addEventListener("input", function () {
        updateSpendLadderPreview(
          Number($("slider-cap").value),
          Number($("slider-spent").value),
          Number($("slider-grace").value)
        );
      });
    });

    $("spend-cap-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const res = await apiPost("/api/spend-cap", {
          monthly_cap_usd: Number($("slider-cap").value),
          spent_usd: Number($("slider-spent").value),
          fast_model_grace_remaining_usd: Number($("slider-grace").value)
        });
        if (!res.ok) {
          showToast("Spend cap rejected: " + (res.data.error || res.status), "error");
          return;
        }
        showToast("Saved monthly AI spend cap ($" + res.data.spend_cap.monthly_cap_usd + ").", "ok");
      } catch (err) {
        showToast("Network error saving spend cap: " + err.message, "error");
      }
    });

    $("wizard-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      try {
        const res = await apiPost("/api/wizard", {
          industry: $("wiz-industry").value,
          cloud_stack: $("wiz-cloud").value,
          automation: $("wiz-comfort").value
        });
        if (!res.ok) {
          showToast("Preset update failed: " + (res.data.error || res.status), "error");
          return;
        }
        showToast(
          "Applied preset \"" +
            res.data.preset.preset_name +
            "\" & signed audit entry " +
            res.data.merkle_entry_id +
            ".",
          "ok"
        );
        await refreshAll();
      } catch (err) {
        showToast("Network error saving preset: " + err.message, "error");
      }
    });

    $("replay-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      runReplay();
    });

    $("eml-preset-phish").addEventListener("click", function () {
      $("email-raw").value = SAMPLE_PHISH_EMAIL;
      runEmailScan();
    });
    $("eml-preset-clean").addEventListener("click", function () {
      $("email-raw").value = SAMPLE_CLEAN_EMAIL;
      runEmailScan();
    });
    $("email-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      runEmailScan();
    });

    document.querySelectorAll("#cve-chips .chip-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        $("cve-pkg").value = btn.dataset.pkg;
        $("cve-ver").value = btn.dataset.ver;
        runCveCheck();
      });
    });
    $("cve-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      runCveCheck();
    });

    $("btn-refresh-merkle").addEventListener("click", loadMerkle);
    $("btn-verify-merkle").addEventListener("click", async function () {
      const box = $("merkle-verify-result");
      box.hidden = false;
      clearEl(box);
      try {
        const res = await apiPost("/api/merkle/verify", {});
        if (res.ok && res.data.valid) {
          box.className = "result-panel ok";
          box.appendChild(el("span", "pill pill-ok", "CHAIN & DUAL PQC SIGNATURES VERIFIED"));
          box.appendChild(
            el(
              "div",
              "footnote mono",
              "entries=" +
                res.data.entries_verified +
                " | inclusion_proofs=" +
                res.data.inclusion_proofs_verified +
                " | elapsed=" +
                res.data.elapsed_ms +
                "ms | root=" +
                shortDigest(res.data.root_digest)
            )
          );
          showToast("All Merkle entries & Ed25519 + ML-DSA-65 signatures verified.", "ok");
        } else {
          box.className = "result-panel danger";
          box.appendChild(el("span", "pill pill-danger", "INTEGRITY VERIFICATION FAILED"));
          box.appendChild(el("div", "footnote mono", res.data.error || "Verification error"));
          showToast("Merkle chain verification failed!", "error");
        }
        await refreshAll();
      } catch (err) {
        box.className = "result-panel danger";
        box.appendChild(el("span", "pill pill-danger", "VERIFICATION ERROR"));
        box.appendChild(el("div", "footnote mono", err.message));
        showToast("Network error during Merkle verification: " + err.message, "error");
      }
    });

    $("btn-preview-cbom").addEventListener("click", async function () {
      const pre = $("cbom-json-preview");
      if (!pre.hidden) {
        pre.hidden = true;
        return;
      }
      const res = await apiGet("/api/cbom/cyclonedx");
      if (res.ok) {
        pre.textContent = JSON.stringify(res.data, null, 2);
        pre.hidden = false;
      }
    });

    document.querySelectorAll("#roe-presets .chip-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const p = ROE_PRESETS[btn.dataset.roe];
        if (!p) return;
        $("roe-adapter").value = p.adapter;
        $("roe-cidr").value = p.cidr;
        $("roe-ring").value = p.ring;
        $("roe-mode").value = p.mode;
        $("roe-approvers").value = p.approvers;
        $("roe-l0-l2").checked = p.l0l2;
        $("roe-tamper").checked = p.tamper;
        $("roe-byo-agpl").checked = p.byoAgpl;
        runRoeCheck();
      });
    });
    $("roe-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      runRoeCheck();
    });

    $("ocsf-filter-text").addEventListener("input", function () {
      if (cachedState) renderOcsfTable(cachedState);
    });
    $("ocsf-filter-class").addEventListener("change", function () {
      if (cachedState) renderOcsfTable(cachedState);
    });
  }

  document.addEventListener("DOMContentLoaded", async function () {
    $("email-raw").value = SAMPLE_PHISH_EMAIL;
    wireEvents();
    await refreshAll();
    if (cachedMerkle === null) {
      await loadMerkle();
    }
    await runReplay();
    await runEmailScan();
    await runCveCheck();
    await runRoeCheck();
  });
})();
