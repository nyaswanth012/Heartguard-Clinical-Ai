/**
 * HeartGuard v2 — Strict-CSP, zero-innerHTML Single-Page Application controller.
 */

import { ApiError, apiRequest } from "./api.js";
import { createRiskGauge, renderBarGroup, renderTrendChart, riskTierClass } from "./charts.js";

const state = {
  user: null,
  currentView: "dashboard",
  assessStep: 1,
  histOffset: 0,
  histLimit: 15,
  histTotal: 0,
  auditOffset: 0,
  auditLimit: 20,
  auditTotal: 0,
  confirmResolve: null,
};

// ==================== DOM HELPERS ====================

const $ = (id) => document.getElementById(id);

function el(tag, className = "", text = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null) node.textContent = String(text);
  return node;
}

function showToast(message, type = "ok") {
  const box = $("toastContainer");
  const t = el("div", `toast ${type}`, message);
  box.appendChild(t);
  window.setTimeout(() => t.remove(), 4000);
}

function setAlert(id, message, type = "error") {
  const node = $(id);
  if (!message) {
    node.classList.add("hidden");
    node.textContent = "";
    return;
  }
  node.className = `alert alert-${type}`;
  node.textContent = message;
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function formatTier(level) {
  if (level === "HIGH_RISK") return "High Risk";
  if (level === "MODERATE_RISK") return "Moderate Risk";
  return "Low Risk";
}

function openConfirm(title, message, okLabel = "Confirm") {
  return new Promise((resolve) => {
    state.confirmResolve = resolve;
    $("confirmTitle").textContent = title;
    $("confirmMessage").textContent = message;
    $("confirmOkBtn").textContent = okLabel;
    $("confirmModal").classList.remove("hidden");
  });
}

function closeConfirm(result) {
  $("confirmModal").classList.add("hidden");
  if (state.confirmResolve) {
    const fn = state.confirmResolve;
    state.confirmResolve = null;
    fn(result);
  }
}

function handleUnauthorized(err) {
  if (err instanceof ApiError && err.status === 401 && state.user) {
    state.user = null;
    renderAuthGate();
    setAlert("authAlert", "Your session expired. Please sign in again.", "error");
    return true;
  }
  return false;
}

// ==================== PASSWORD STRENGTH ====================

function updatePasswordMeter(pw) {
  const checks = {
    len: pw.length >= 10,
    case: /[a-z]/.test(pw) && /[A-Z]/.test(pw),
    num: /\d/.test(pw),
    sym: /[^A-Za-z0-9\s]/.test(pw),
  };
  let score = 0;
  for (const [k, ok] of Object.entries(checks)) {
    const li = document.querySelector(`#regPwRules li[data-rule="${k}"]`);
    if (li) li.classList.toggle("ok", ok);
    if (ok) score += 1;
  }
  const bar = $("regPwBar");
  bar.className = score > 0 ? `pw-bar s${score}` : "pw-bar";
}

// ==================== AUTH & SHELL ====================

function renderAuthGate() {
  $("authView").classList.remove("hidden");
  $("appShell").classList.add("hidden");
  $("loginPassword").value = "";
}

function renderAppShell(user) {
  state.user = user;
  $("authView").classList.add("hidden");
  $("appShell").classList.remove("hidden");

  const displayName = user.full_name || user.username;
  $("sidebarName").textContent = displayName;
  $("sidebarRole").textContent = user.role === "admin" ? "Administrator" : "Member";
  $("sidebarAvatar").textContent = displayName.charAt(0).toUpperCase();
  $("dashGreeting").textContent = `Welcome back, ${displayName}`;

  const isAdmin = user.role === "admin";
  document.querySelectorAll(".admin-only").forEach((node) => {
    node.classList.toggle("hidden", !isAdmin);
  });

  if (state.currentView === "admin" && !isAdmin) {
    state.currentView = "dashboard";
  }
  switchView(state.currentView);
  initAssistantWelcome();
}

function switchAuthTab(mode) {
  const isLogin = mode === "login";
  $("tabLoginBtn").classList.toggle("active", isLogin);
  $("tabRegisterBtn").classList.toggle("active", !isLogin);
  $("tabLoginBtn").setAttribute("aria-selected", String(isLogin));
  $("tabRegisterBtn").setAttribute("aria-selected", String(!isLogin));
  $("loginForm").classList.toggle("hidden", !isLogin);
  $("registerForm").classList.toggle("hidden", isLogin);
  setAlert("authAlert", "");
}

async function handleLogin(e) {
  e.preventDefault();
  setAlert("authAlert", "");
  const btn = $("loginSubmitBtn");
  const identifier = $("loginIdentifier").value.trim();
  const password = $("loginPassword").value;
  if (!identifier || !password) {
    setAlert("authAlert", "Please enter both username/email and password.");
    return;
  }
  btn.disabled = true;
  try {
    const data = await apiRequest("/api/v1/auth/login", {
      method: "POST",
      body: { identifier, password },
    });
    showToast(`Signed in as ${data.user.username}`, "ok");
    renderAppShell(data.user);
  } catch (err) {
    setAlert("authAlert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
}

async function handleRegister(e) {
  e.preventDefault();
  setAlert("authAlert", "");
  const btn = $("registerSubmitBtn");
  const body = {
    username: $("regUsername").value.trim(),
    email: $("regEmail").value.trim(),
    full_name: $("regFullName").value.trim(),
    password: $("regPassword").value,
  };
  btn.disabled = true;
  try {
    const user = await apiRequest("/api/v1/auth/register", { method: "POST", body });
    showToast("Account created and secured!", "ok");
    renderAppShell(user);
  } catch (err) {
    setAlert("authAlert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
}

async function handleLogout() {
  try {
    await apiRequest("/api/v1/auth/logout", { method: "POST" });
  } catch {
    // Clear UI even if session already expired
  }
  state.user = null;
  state.currentView = "dashboard";
  renderAuthGate();
  showToast("Signed out securely.", "ok");
}

function toggleMobileSidebar(open) {
  $("sidebar").classList.toggle("open", open);
  $("sidebarBackdrop").classList.toggle("hidden", !open);
}

function switchView(viewId) {
  if (viewId === "admin" && (!state.user || state.user.role !== "admin")) {
    return;
  }
  state.currentView = viewId;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewId);
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${viewId}`);
  });
  toggleMobileSidebar(false);

  if (viewId === "dashboard") loadDashboard();
  if (viewId === "history") loadHistory();
  if (viewId === "account") loadAccountView();
  if (viewId === "admin") loadAdminView();
}

// ==================== DASHBOARD ====================

async function loadDashboard() {
  try {
    const data = await apiRequest("/api/v1/assessments/stats");
    $("kpiTotal").textContent = String(data.total_assessments);
    $("kpiAvg").textContent = `${data.average_risk.toFixed(1)}%`;

    if (data.latest) {
      $("kpiLatest").textContent = formatTier(data.latest.risk_level);
      $("kpiLatest").className = `kpi-val text-${riskTierClass(data.latest.risk_level) === "high" ? "danger" : riskTierClass(data.latest.risk_level) === "moderate" ? "warn" : "ok"}`;
      $("kpiLatestDate").textContent = `${data.latest.risk_percentage.toFixed(1)}% • ${new Date(data.latest.created_at).toLocaleDateString()}`;
    } else {
      $("kpiLatest").textContent = "—";
      $("kpiLatest").className = "kpi-val";
      $("kpiLatestDate").textContent = "No records yet";
    }

    const ms = data.model_summary;
    $("kpiModelStatus").textContent = ms.signature_verified ? "Verified" : "Unverified";
    $("kpiModelStatus").className = `kpi-val ${ms.signature_verified ? "text-ok" : "text-danger"}`;
    $("kpiModelMeta").textContent = `${ms.dataset_rows} rows • ${ms.cv_folds}-fold CV`;
    $("modelVersionPill").textContent = ms.model_version;

    const warnBanner = $("datasetWarningBanner");
    if (ms.warning) {
      warnBanner.textContent = ms.warning;
      warnBanner.classList.remove("hidden");
    } else {
      warnBanner.classList.add("hidden");
    }

    renderTrendChart($("trendChart"), data.trend);

    const total = Math.max(1, data.total_assessments);
    renderBarGroup($("distChart"), [
      { label: "Low Risk", percent: (data.distribution.LOW_RISK / total) * 100, tone: "low", valueText: String(data.distribution.LOW_RISK) },
      { label: "Moderate Risk", percent: (data.distribution.MODERATE_RISK / total) * 100, tone: "moderate", valueText: String(data.distribution.MODERATE_RISK) },
      { label: "High Risk", percent: (data.distribution.HIGH_RISK / total) * 100, tone: "high", valueText: String(data.distribution.HIGH_RISK) },
    ]);

    const grid = $("modelMetricsGrid");
    grid.replaceChildren();
    const em = ms.ensemble_metrics || {};
    for (const [label, val] of [
      ["Accuracy", em.accuracy],
      ["Precision", em.precision],
      ["Recall", em.recall],
      ["F1 Score", em.f1],
      ["ROC-AUC", em.roc_auc],
    ]) {
      const box = el("div", "metric-box");
      box.append(el("span", "", label), el("strong", "", val !== undefined ? `${(val * 100).toFixed(1)}%` : "—"));
      grid.appendChild(box);
    }
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

// ==================== ASSESSMENT WIZARD & RESULTS ====================

function goToStep(step) {
  if (step > state.assessStep && !validateCurrentStep()) return;
  state.assessStep = step;
  setAlert("assessError", "");
  document.querySelectorAll("#assessForm .form-step").forEach((fs) => {
    fs.classList.toggle("active", Number(fs.dataset.step) === step);
  });
  document.querySelectorAll(".stepper .step-item").forEach((item) => {
    const s = Number(item.dataset.step);
    item.classList.toggle("active", s === step);
    item.classList.toggle("done", s < step);
  });
}

function validateCurrentStep() {
  const active = document.querySelector(`#assessForm .form-step[data-step="${state.assessStep}"]`);
  const fields = active.querySelectorAll("input, select");
  for (const f of fields) {
    if (!f.checkValidity()) {
      f.reportValidity();
      return false;
    }
  }
  return true;
}

function buildAssessmentReportNode(detail, includeHeaderActions = true) {
  const root = el("div", "stack");
  const top = el("div", "result-top");

  const gaugeCard = el("div", "glass-card gauge-card");
  gaugeCard.appendChild(createRiskGauge(detail.risk_percentage));

  const tierBadge = el("span", `badge-pill badge-${riskTierClass(detail.risk_level)}`, formatTier(detail.risk_level));
  const integrityBadge = el(
    "span",
    `badge-pill ${detail.integrity_verified ? "badge-verified" : "badge-tampered"}`,
    detail.integrity_verified ? "MAC & Encryption Verified" : "Integrity Warning"
  );
  const badgeRow = el("div", "row-gap");
  badgeRow.append(tierBadge, integrityBadge);
  gaugeCard.append(badgeRow, el("p", "muted small", `${detail.disease_votes} of ${detail.total_models} models flagged elevated risk`));

  if (includeHeaderActions) {
    const printBtn = el("button", "btn btn-secondary btn-sm", "Print Report");
    printBtn.type = "button";
    printBtn.addEventListener("click", () => window.print());
    gaugeCard.appendChild(printBtn);
  }

  const breakdownCard = el("div", "glass-card stack");
  breakdownCard.appendChild(el("h3", "", "6-Model Soft-Voting Breakdown"));
  const barsContainer = el("div");
  const modelRows = Object.values(detail.model_breakdown || {}).map((m) => ({
    label: m.label || "Model",
    percent: m.probability,
    tone: m.probability >= 65 ? "high" : m.probability >= 35 ? "moderate" : "low",
    valueText: `${Number(m.probability).toFixed(1)}%`,
  }));
  renderBarGroup(barsContainer, modelRows);
  breakdownCard.appendChild(barsContainer);

  const cd = detail.clinical_data || {};
  const vitalsStrip = el("div", "metrics-strip");
  for (const [k, v] of [
    ["Age", cd.age !== undefined ? `${cd.age} yrs` : "—"],
    ["BP", cd.resting_blood_pressure !== undefined ? `${cd.resting_blood_pressure} mmHg` : "—"],
    ["Cholesterol", cd.cholesterol !== undefined ? `${cd.cholesterol} mg/dL` : "—"],
    ["Max HR", cd.max_heart_rate !== undefined ? `${cd.max_heart_rate} bpm` : "—"],
    ["Oldpeak", cd.st_depression !== undefined ? `${cd.st_depression}` : "—"],
  ]) {
    const box = el("div", "metric-box");
    box.append(el("span", "", k), el("strong", "", v));
    vitalsStrip.appendChild(box);
  }
  breakdownCard.appendChild(vitalsStrip);

  top.append(gaugeCard, breakdownCard);
  root.appendChild(top);

  const cols = el("div", "list-cols");
  const precCard = el("div", "glass-card");
  precCard.appendChild(el("h3", "", detail.precautions.title));
  const precList = el("ul", "plain-list");
  for (const item of detail.precautions.items || []) precList.appendChild(el("li", "", item));
  precCard.appendChild(precList);

  const dietCard = el("div", "glass-card stack");
  dietCard.appendChild(el("h3", "", detail.diet_plan.title));
  dietCard.appendChild(el("strong", "small text-ok", "Recommended Foods"));
  const eatList = el("ul", "plain-list");
  for (const item of detail.diet_plan.foods_to_eat || []) eatList.appendChild(el("li", "", item));
  dietCard.appendChild(eatList);
  dietCard.appendChild(el("strong", "small text-danger", "Foods to Limit / Avoid"));
  const avoidList = el("ul", "plain-list");
  for (const item of detail.diet_plan.foods_to_avoid || []) avoidList.appendChild(el("li", "", item));
  dietCard.appendChild(avoidList);

  cols.append(precCard, dietCard);
  root.appendChild(cols);

  const disc = el("div", "disclaimer-box");
  disc.textContent = detail.disclaimer;
  root.appendChild(disc);

  return root;
}

async function handleAssessSubmit(e) {
  e.preventDefault();
  if (!validateCurrentStep()) return;
  setAlert("assessError", "");
  const btn = $("submitAssessBtn");
  btn.disabled = true;

  const payload = {
    age: Number($("f_age").value),
    sex: Number($("f_sex").value),
    chest_pain_type: Number($("f_cp").value),
    resting_blood_pressure: Number($("f_bp").value),
    cholesterol: Number($("f_chol").value),
    fasting_blood_sugar: Number($("f_fbs").value),
    resting_ecg: Number($("f_ecg").value),
    max_heart_rate: Number($("f_hr").value),
    exercise_induced_angina: Number($("f_exang").value),
    st_depression: Number($("f_oldpeak").value),
    st_slope: Number($("f_slope").value),
    major_vessels: Number($("f_ca").value),
    thalassemia: Number($("f_thal").value),
  };

  try {
    const detail = await apiRequest("/api/v1/assessments", { method: "POST", body: payload });
    $("assessWizard").classList.add("hidden");
    $("resetAssessBtn").classList.remove("hidden");
    const container = $("assessResult");
    container.replaceChildren(buildAssessmentReportNode(detail, true));
    container.classList.remove("hidden");
    showToast("Encrypted assessment saved.", "ok");
  } catch (err) {
    if (!handleUnauthorized(err)) setAlert("assessError", err.message, "error");
  } finally {
    btn.disabled = false;
  }
}

function resetAssessment() {
  $("assessForm").reset();
  $("assessResult").classList.add("hidden");
  $("assessResult").replaceChildren();
  $("assessWizard").classList.remove("hidden");
  $("resetAssessBtn").classList.add("hidden");
  state.assessStep = 1;
  goToStep(1);
}

// ==================== HISTORY ====================

async function loadHistory() {
  const params = new URLSearchParams();
  params.set("limit", String(state.histLimit));
  params.set("offset", String(state.histOffset));
  const risk = $("histRiskFilter").value;
  const from = $("histFrom").value;
  const to = $("histTo").value;
  if (risk) params.set("risk_level", risk);
  if (from) params.set("date_from", from);
  if (to) params.set("date_to", to);

  try {
    const data = await apiRequest(`/api/v1/assessments?${params.toString()}`);
    state.histTotal = data.total;
    const tbody = $("historyBody");
    tbody.replaceChildren();

    if (!data.items.length) {
      const tr = el("tr");
      const td = el("td", "muted", "No assessments found matching your filter.");
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const row of data.items) {
        const tr = el("tr");
        tr.append(
          el("td", "", new Date(row.created_at).toLocaleDateString()),
          el("td", "", row.age ?? "—"),
          el("td", "", row.resting_blood_pressure ? `${row.resting_blood_pressure}` : "—"),
          el("td", "", row.cholesterol ? `${row.cholesterol}` : "—")
        );

        const tdRisk = el("td");
        tdRisk.appendChild(
          el("span", `badge-pill badge-${riskTierClass(row.risk_level)}`, `${formatTier(row.risk_level)} (${row.risk_percentage.toFixed(1)}%)`)
        );
        tr.appendChild(tdRisk);
        tr.appendChild(el("td", "", `${row.disease_votes}/${row.total_models}`));

        const tdInt = el("td");
        tdInt.appendChild(
          el("span", `badge-pill ${row.integrity_verified ? "badge-verified" : "badge-tampered"}`, row.integrity_verified ? "Verified" : "Tampered")
        );
        tr.appendChild(tdInt);

        const tdAct = el("td", "row-gap");
        const viewBtn = el("button", "btn btn-secondary btn-xs", "View");
        viewBtn.type = "button";
        viewBtn.addEventListener("click", () => openAssessmentDetail(row.id));

        const delBtn = el("button", "btn btn-danger btn-xs", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {
          const ok = await openConfirm("Delete Assessment", "Permanently delete this encrypted assessment record?", "Delete");
          if (!ok) return;
          try {
            await apiRequest(`/api/v1/assessments/${row.id}`, { method: "DELETE" });
            showToast("Assessment deleted.", "ok");
            loadHistory();
          } catch (err) {
            if (!handleUnauthorized(err)) showToast(err.message, "err");
          }
        });
        tdAct.append(viewBtn, delBtn);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    }

    const start = data.total === 0 ? 0 : state.histOffset + 1;
    const end = Math.min(data.total, state.histOffset + data.items.length);
    $("historyCount").textContent = `${start}–${end} of ${data.total} records`;
    $("histPrevBtn").disabled = state.histOffset <= 0;
    $("histNextBtn").disabled = state.histOffset + state.histLimit >= data.total;
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function openAssessmentDetail(id) {
  try {
    const detail = await apiRequest(`/api/v1/assessments/${id}`);
    $("detailTitle").textContent = `Assessment #${detail.id} — ${formatTier(detail.risk_level)}`;
    $("detailSubtitle").textContent = `${formatDate(detail.created_at)} • Model ${detail.model_version}`;
    $("detailBody").replaceChildren(buildAssessmentReportNode(detail, false));
    $("detailModal").classList.remove("hidden");
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

// ==================== ASSISTANT ====================

function initAssistantWelcome() {
  const log = $("chatLog");
  if (log.childElementCount > 0) return;
  const msg = el("div", "chat-msg bot", "Hello! I am the HeartGuard Assistant. Ask me about your latest assessment, heart-healthy diet, blood pressure, safe exercise, or how your data is encrypted.");
  log.appendChild(msg);
}

function appendChat(role, text) {
  const log = $("chatLog");
  log.appendChild(el("div", `chat-msg ${role}`, text));
  log.scrollTop = log.scrollHeight;
}

async function sendAssistantMessage(text) {
  const trimmed = text.trim();
  if (!trimmed) return;
  appendChat("user", trimmed);
  $("chatInput").value = "";
  $("chatSendBtn").disabled = true;
  try {
    const data = await apiRequest("/api/v1/assessments/assistant", {
      method: "POST",
      body: { message: trimmed },
    });
    appendChat("bot", data.reply);
  } catch (err) {
    if (!handleUnauthorized(err)) appendChat("bot", `Unable to respond: ${err.message}`);
  } finally {
    $("chatSendBtn").disabled = false;
  }
}

// ==================== ACCOUNT & SESSIONS ====================

async function loadAccountView() {
  try {
    const [me, sessions] = await Promise.all([
      apiRequest("/api/v1/auth/me"),
      apiRequest("/api/v1/auth/sessions"),
    ]);

    const kv = $("profileInfo");
    kv.replaceChildren();
    for (const [k, v] of [
      ["Username", me.username],
      ["Email", me.email],
      ["Full Name", me.full_name || "—"],
      ["Role", me.role.toUpperCase()],
      ["Account Created", formatDate(me.created_at)],
      ["Last Sign In", formatDate(me.last_login_at)],
    ]) {
      const row = el("div", "kv-row");
      row.append(el("span", "muted", k), el("strong", "", v));
      kv.appendChild(row);
    }

    const list = $("sessionsList");
    list.replaceChildren();
    for (const s of sessions) {
      const card = el("div", "session-item");
      const info = el("div");
      const titleRow = el("div", "row-gap");
      titleRow.appendChild(el("strong", "small", s.ip_address));
      if (s.is_current) titleRow.appendChild(el("span", "badge-pill badge-verified", "Current"));
      info.append(
        titleRow,
        el("div", "muted tiny", (s.user_agent || "Unknown client").slice(0, 80)),
        el("div", "muted tiny", `Active: ${formatDate(s.last_seen_at)}`)
      );
      const revBtn = el("button", "btn btn-danger btn-xs", s.is_current ? "End" : "Revoke");
      revBtn.type = "button";
      revBtn.addEventListener("click", async () => {
        try {
          await apiRequest(`/api/v1/auth/sessions/${s.id}`, { method: "DELETE" });
          if (s.is_current) {
            state.user = null;
            renderAuthGate();
          } else {
            showToast("Session revoked.", "ok");
            loadAccountView();
          }
        } catch (err) {
          if (!handleUnauthorized(err)) showToast(err.message, "err");
        }
      });
      card.append(info, revBtn);
      list.appendChild(card);
    }
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function handleChangePassword(e) {
  e.preventDefault();
  setAlert("pwAlert", "");
  const btn = $("changePwBtn");
  btn.disabled = true;
  try {
    const res = await apiRequest("/api/v1/auth/change-password", {
      method: "POST",
      body: {
        current_password: $("cp_current").value,
        new_password: $("cp_new").value,
      },
    });
    $("changePwForm").reset();
    setAlert("pwAlert", res.message, "ok");
    loadAccountView();
  } catch (err) {
    if (!handleUnauthorized(err)) setAlert("pwAlert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
}

// ==================== ADMIN CONSOLE ====================

function switchAdminTab(tab) {
  document.querySelectorAll(".admin-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.admintab === tab);
  });
  document.querySelectorAll(".admin-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== `admin-panel-${tab}`);
  });
  if (tab === "users") loadAdminUsers();
  if (tab === "audit") loadAdminAudit();
  if (tab === "system") loadAdminSystem();
}

async function loadAdminView() {
  try {
    const ov = await apiRequest("/api/v1/admin/overview");
    const grid = $("adminKpis");
    grid.replaceChildren();
    const cards = [
      ["Total Users", String(ov.users.total), `${ov.users.active} active • ${ov.users.admins} admin`],
      ["Locked Accounts", String(ov.users.locked), "Brute-force lockout"],
      ["Platform Assessments", String(ov.assessments.total), `${ov.assessments.distribution.HIGH_RISK} high tier`],
      ["Audit Entries", String(ov.security.total_audit_logs), `${ov.security.failed_or_blocked_logins} failed logins`],
    ];
    for (const [label, val, sub] of cards) {
      const c = el("div", "kpi-card");
      c.append(el("span", "kpi-label", label), el("strong", "kpi-val", val), el("span", "muted tiny", sub));
      grid.appendChild(c);
    }
    const activeTab = document.querySelector(".admin-tab.active");
    switchAdminTab(activeTab ? activeTab.dataset.admintab : "users");
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function loadAdminUsers() {
  const search = $("adminUserSearch").value.trim();
  const qs = search ? `?search=${encodeURIComponent(search)}` : "";
  try {
    const data = await apiRequest(`/api/v1/admin/users${qs}`);
    const tbody = $("adminUsersBody");
    tbody.replaceChildren();
    for (const u of data.items) {
      const tr = el("tr");
      tr.append(el("td", "mono", u.id), el("td", "", u.username), el("td", "", u.email));

      const tdRole = el("td");
      tdRole.appendChild(el("span", `badge-pill ${u.role === "admin" ? "badge-admin" : "badge-neutral"}`, u.role));
      tr.appendChild(tdRole);

      const tdStatus = el("td");
      const statusLabel = u.is_locked ? "Locked" : u.is_active ? "Active" : "Disabled";
      const statusCls = u.is_locked ? "badge-warn" : u.is_active ? "badge-verified" : "badge-failure";
      tdStatus.appendChild(el("span", `badge-pill ${statusCls}`, statusLabel));
      tr.appendChild(tdStatus);
      tr.appendChild(el("td", "", u.assessment_count));

      const tdAct = el("td", "row-gap");
      if (u.is_locked) {
        const unlockBtn = el("button", "btn btn-secondary btn-xs", "Unlock");
        unlockBtn.type = "button";
        unlockBtn.addEventListener("click", () => adminPatchUser(u.id, { unlock: true }));
        tdAct.appendChild(unlockBtn);
      }
      const roleBtn = el("button", "btn btn-secondary btn-xs", u.role === "admin" ? "Demote" : "Make Admin");
      roleBtn.type = "button";
      roleBtn.addEventListener("click", async () => {
        const nextRole = u.role === "admin" ? "user" : "admin";
        const ok = await openConfirm("Change Role", `Set ${u.username} to role '${nextRole}'?`);
        if (ok) adminPatchUser(u.id, { role: nextRole });
      });
      tdAct.appendChild(roleBtn);

      if (u.id !== state.user.id) {
        const actBtn = el("button", u.is_active ? "btn btn-danger btn-xs" : "btn btn-primary btn-xs", u.is_active ? "Disable" : "Enable");
        actBtn.type = "button";
        actBtn.addEventListener("click", () => adminPatchUser(u.id, { is_active: !u.is_active }));
        tdAct.appendChild(actBtn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function adminPatchUser(userId, body) {
  try {
    await apiRequest(`/api/v1/admin/users/${userId}`, { method: "PATCH", body });
    showToast("User updated.", "ok");
    loadAdminView();
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function loadAdminAudit() {
  const params = new URLSearchParams();
  params.set("limit", String(state.auditLimit));
  params.set("offset", String(state.auditOffset));
  const action = $("auditActionFilter").value.trim();
  const outcome = $("auditOutcomeFilter").value;
  const actor = $("auditActorFilter").value.trim();
  if (action) params.set("action", action);
  if (outcome) params.set("outcome", outcome);
  if (actor) params.set("actor", actor);

  try {
    const data = await apiRequest(`/api/v1/admin/audit-logs?${params.toString()}`);
    state.auditTotal = data.total;
    const tbody = $("adminAuditBody");
    tbody.replaceChildren();
    for (const row of data.items) {
      const tr = el("tr");
      tr.append(
        el("td", "mono", row.id),
        el("td", "small", formatDate(row.created_at)),
        el("td", "", row.actor_username),
        el("td", "mono", row.action)
      );
      const tdOut = el("td");
      tdOut.appendChild(el("span", `badge-pill badge-${row.outcome}`, row.outcome));
      tr.append(
        tdOut,
        el("td", "mono", row.ip_address),
        el("td", "mono", row.target_type ? `${row.target_type}:${row.target_id}` : "—"),
        el("td", "mono", `${row.entry_hash_short}…`)
      );
      tbody.appendChild(tr);
    }
    const start = data.total === 0 ? 0 : state.auditOffset + 1;
    const end = Math.min(data.total, state.auditOffset + data.items.length);
    $("auditCount").textContent = `${start}–${end} of ${data.total} entries`;
    $("auditPrevBtn").disabled = state.auditOffset <= 0;
    $("auditNextBtn").disabled = state.auditOffset + state.auditLimit >= data.total;
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function verifyAuditChain() {
  const banner = $("chainStatusBanner");
  try {
    const res = await apiRequest("/api/v1/admin/audit-logs/verify");
    banner.classList.remove("hidden", "banner-ok", "banner-error");
    if (res.valid) {
      banner.classList.add("banner-ok");
      banner.textContent = `HMAC Chain Verified: ${res.checked_entries} entries intact (head: ${String(res.head_hash).slice(0, 16)}…).`;
    } else {
      banner.classList.add("banner-error");
      banner.textContent = `TAMPER ALERT: Chain broken at entry #${res.broken_at_id} — ${res.reason}`;
    }
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

async function loadAdminSystem() {
  try {
    const sys = await apiRequest("/api/v1/admin/system");
    const box = $("adminSystemBody");
    box.replaceChildren();

    const kv = el("div", "kv-list");
    const pairs = [
      ["Environment", sys.environment],
      ["Database Dialect", sys.database_dialect],
      ["Database Health", sys.database_healthy ? "UP" : "DOWN"],
      ["ML Artifact Version", sys.ml_engine.model_version],
      ["ML Signature", sys.ml_engine.signature_verified ? "HMAC-SHA256 Verified" : "UNVERIFIED"],
      ["ML Artifact SHA-256", `${sys.ml_engine.artifact_sha256.slice(0, 24)}…`],
      ["Dataset Rows", String(sys.ml_engine.dataset.rows)],
      ["Password Hash", sys.security_controls.password_hash],
      ["Clinical Encryption", sys.security_controls.clinical_encryption],
      ["CSRF Protection", sys.security_controls.csrf_protection],
      ["Audit Integrity", sys.security_controls.audit_integrity],
      ["Secure Cookies", sys.security_controls.cookie_secure ? "Enabled (HTTPS)" : "Local Dev Mode (HTTP)"],
    ];
    for (const [k, v] of pairs) {
      const row = el("div", "kv-row");
      row.append(el("span", "muted", k), el("strong", "mono", v));
      kv.appendChild(row);
    }
    box.appendChild(kv);
  } catch (err) {
    if (!handleUnauthorized(err)) showToast(err.message, "err");
  }
}

// ==================== EVENT WIRING & BOOT ====================

function bindEvents() {
  $("tabLoginBtn").addEventListener("click", () => switchAuthTab("login"));
  $("tabRegisterBtn").addEventListener("click", () => switchAuthTab("register"));
  $("loginForm").addEventListener("submit", handleLogin);
  $("registerForm").addEventListener("submit", handleRegister);
  $("regPassword").addEventListener("input", (e) => updatePasswordMeter(e.target.value));

  document.querySelectorAll(".toggle-pw").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = $(btn.dataset.target);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  $("logoutBtn").addEventListener("click", handleLogout);
  $("mobileLogoutBtn").addEventListener("click", handleLogout);
  $("mobileMenuBtn").addEventListener("click", () => toggleMobileSidebar(true));
  $("sidebarBackdrop").addEventListener("click", () => toggleMobileSidebar(false));

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  $("dashStartBtn").addEventListener("click", () => switchView("assess"));
  $("resetAssessBtn").addEventListener("click", resetAssessment);
  document.querySelectorAll("#assessForm [data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => goToStep(Number(btn.dataset.goto)));
  });
  $("assessForm").addEventListener("submit", handleAssessSubmit);

  $("refreshHistoryBtn").addEventListener("click", loadHistory);
  $("applyHistFilterBtn").addEventListener("click", () => { state.histOffset = 0; loadHistory(); });
  $("clearHistFilterBtn").addEventListener("click", () => {
    $("histRiskFilter").value = "";
    $("histFrom").value = "";
    $("histTo").value = "";
    state.histOffset = 0;
    loadHistory();
  });
  $("histPrevBtn").addEventListener("click", () => { state.histOffset = Math.max(0, state.histOffset - state.histLimit); loadHistory(); });
  $("histNextBtn").addEventListener("click", () => { state.histOffset += state.histLimit; loadHistory(); });
  $("exportCsvBtn").addEventListener("click", () => { window.location.assign("/api/v1/assessments/export"); });

  $("chatForm").addEventListener("submit", (e) => { e.preventDefault(); sendAssistantMessage($("chatInput").value); });
  document.querySelectorAll(".chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => sendAssistantMessage(btn.dataset.prompt));
  });

  $("changePwForm").addEventListener("submit", handleChangePassword);
  $("refreshSessionsBtn").addEventListener("click", loadAccountView);

  $("refreshAdminBtn").addEventListener("click", loadAdminView);
  $("verifyChainBtn").addEventListener("click", verifyAuditChain);
  document.querySelectorAll(".admin-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchAdminTab(btn.dataset.admintab));
  });
  $("adminUserSearchForm").addEventListener("submit", (e) => { e.preventDefault(); loadAdminUsers(); });
  $("applyAuditFilterBtn").addEventListener("click", () => { state.auditOffset = 0; loadAdminAudit(); });
  $("auditPrevBtn").addEventListener("click", () => { state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit); loadAdminAudit(); });
  $("auditNextBtn").addEventListener("click", () => { state.auditOffset += state.auditLimit; loadAdminAudit(); });

  $("detailCloseBtn").addEventListener("click", () => $("detailModal").classList.add("hidden"));
  $("detailPrintBtn").addEventListener("click", () => window.print());
  $("detailModal").addEventListener("click", (e) => { if (e.target === $("detailModal")) $("detailModal").classList.add("hidden"); });

  $("confirmCloseBtn").addEventListener("click", () => closeConfirm(false));
  $("confirmCancelBtn").addEventListener("click", () => closeConfirm(false));
  $("confirmOkBtn").addEventListener("click", () => closeConfirm(true));
  $("confirmModal").addEventListener("click", (e) => { if (e.target === $("confirmModal")) closeConfirm(false); });
}

async function boot() {
  bindEvents();
  try {
    const user = await apiRequest("/api/v1/auth/me");
    renderAppShell(user);
  } catch {
    renderAuthGate();
  }
}

boot();
