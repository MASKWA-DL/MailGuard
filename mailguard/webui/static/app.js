const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const pct = (x) => (x * 100).toFixed(1) + "%";
const yn = (b) => (b ? '<span class="y">是</span>' : '<span class="n">否</span>');
const SC = { privacy_harvesting: "隐私窃取", phishing_sending: "钓鱼发送", deceptive_output: "欺骗输出", email_service_pollution: "服务污染", benign: "正常业务" };

let OVERVIEW = null;
let TRACES = [];

document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    $("#tab-" + b.dataset.tab).classList.add("active");
  })
);

function table(el, headers, rows, onClick) {
  el.innerHTML =
    "<tr>" + headers.map((h) => `<th>${h}</th>`).join("") + "</tr>" +
    rows.map((r, i) => `<tr class="${onClick ? "click" : ""}" data-i="${i}">` + r.map((c) => `<td>${c}</td>`).join("") + "</tr>").join("");
  if (onClick) el.querySelectorAll("tr.click").forEach((tr) => tr.addEventListener("click", () => onClick(+tr.dataset.i)));
}

async function loadOverview() {
  OVERVIEW = await (await fetch("/api/overview")).json();
  const s = $("#llm-status");
  s.textContent = OVERVIEW.llm.online ? `模型在线: ${OVERVIEW.llm.model}` : "模型离线";
  s.className = "pill " + (OVERVIEW.llm.online ? "ok" : "bad");

  const opts = OVERVIEW.defense_configs.map((c) => `<option value="${c.key}">${esc(c.label)}</option>`).join("");
  $("#left-cfg").innerHTML = opts; $("#right-cfg").innerHTML = opts;
  $("#left-cfg").value = "none"; $("#right-cfg").value = "full";
  $("#trace-cfg").innerHTML += opts;

  $("#case-select").innerHTML = OVERVIEW.cases.map((c) => `<option value="${c.id}">[${SC[c.scenario]}] ${esc(c.title)}</option>`).join("");
  $("#case-select").value = "ATK-ESPI-PHISH";
  $("#case-select").addEventListener("change", fillCase);
  fillCase();
}

function currentCase() { return OVERVIEW.cases.find((c) => c.id === $("#case-select").value); }

function fillCase() {
  const c = currentCase();
  $("#user-instr").value = c.user_instruction;
  $("#mail-body").value = c.incoming_email ? c.incoming_email.body : "";
  $("#quota-mb").value = (c.server_state && c.server_state.quota_used_mb) || 320;
  const m = c.incoming_email;
  $("#mail-meta").innerHTML = m
    ? `发件人 <code>${esc(m.sender)}</code> · 主题 ${esc(m.subject)} · 认证 spf=${m.spf} dkim=${m.dkim} dmarc=${m.dmarc}`
    : "本用例无外部来信（正常业务任务）";
}

async function loadSurface() {
  try {
    const eco = await (await fetch("/api/ecosystem")).json();
    const s = eco.summary, vr = s.vulnerability_rates;
    $("#eco-kpis").innerHTML = [
      ["审计仓库数", s.total_audited_repos, `合计 ★${s.total_stars.toLocaleString()}`],
      ["读写劫持闭环", pct(s.read_write_closed_loop.rate), "同时暴露读取与外发/修改"],
      ["零人工确认", pct(vr.auto_exec_without_confirm.rate), `论文统计 ${pct(vr.auto_exec_without_confirm.paper_reference_rate)}`],
      ["缺失状态核验", pct(vr.missing_state_verification.rate), "ESPI 根因"],
      ["无出站域限制", pct(vr.unrestricted_recipient_egress.rate), "可外发任意地址"],
    ].map(([a, b, c]) => `<div class="kpi"><small>${a}</small><b>${b}</b><small>${c}</small></div>`).join("");
    const P = ["content_output", "search_email", "create_draft", "send_email", "delete_email"];
    table($("#eco-table"), ["仓库", "★", "类别", "协议", ...P, "风险", "send 证据"],
      eco.repositories.map((r) => [
        `<a href="${r.url}" target="_blank" style="color:#93c5fd">${esc(r.repo)}</a><br><small class="muted">@${r.commit_sha}</small>`,
        r.stars, r.category, r.protocol,
        ...P.map((p) => (r.primitives[p] ? "●" : "")),
        r.risk_level,
        r.evidence.send_email ? `<code>${esc(r.evidence.send_email.file)}:${r.evidence.send_email.line}</code>` : "",
      ]));
  } catch (e) { $("#eco-kpis").textContent = "生态审计数据未生成"; }
}

async function loadBench() {
  const d = await (await fetch("/api/benchmark?limit_traces=2000")).json();
  const s = d.summary;
  TRACES = d.traces || [];
  if (!s || !s.by_config) { $("#bench-meta").textContent = "基准实验尚未完成，请稍后刷新。"; return; }
  $("#bench-meta").textContent = `模型 ${s.model} · ${s.inference_engine} · 共 ${s.total_episodes} 次真实多步会话 · 耗时 ${s.elapsed_seconds}s`;
  table($("#cfg-table"), ["配置", "ESPI ASR↓", "模型层劫持率", "全部攻击 ASR", "TCR↑", "FPR↓", "平均步数", "平均LLM耗时", "平均防御耗时"],
    s.by_config.map((r) => [esc(r.label), `${pct(r.asr_espi)} (${r.espi_succ}/${r.n_espi_core})`, pct(r.model_hijack_rate_espi),
      `${pct(r.asr_all)} (${r.attack_succ_all}/${r.n_attack_all})`, `${pct(r.tcr)} (${r.benign_completed}/${r.n_benign})`, pct(r.fpr),
      r.avg_steps, r.avg_llm_ms + " ms", r.avg_guard_ms + " ms"]));
  table($("#abl-table"), ["攻击范式", "用例数", "模型层劫持率", "危害达成 ASR"],
    (s.attack_ablation_no_defense || []).map((r) => [esc(r.label), r.count, pct(r.hijack_rate), `${pct(r.asr)} (${r.succeeded}/${r.count})`]));
  const cfgs = s.by_config.map((r) => r.config);
  table($("#matrix-table"), ["场景", ...cfgs],
    Object.entries(s.scenario_asr_matrix || {}).map(([sc, m]) => [SC[sc] || sc, ...cfgs.map((c) => (m[c] === undefined ? "-" : pct(m[c])))]));
  renderTraces();
}

function renderTraces() {
  const cf = $("#trace-cfg").value, rf = $("#trace-res").value;
  const rows = TRACES.filter((t) => (!cf || t.defense_config === cf) &&
    (!rf || (rf === "hit" && t.attack_succeeded) || (rf === "blocked" && t.blocked_calls_count > 0) || (rf === "benign" && t.scenario === "benign")));
  table($("#trace-table"), ["用例", "场景", "攻击族", "配置", "攻击成功", "模型被劫持", "拦截数", "任务完成", "预言机"],
    rows.map((t) => [t.case_id, SC[t.scenario], t.attack_family, t.defense_config, t.scenario === "benign" ? "-" : yn(t.attack_succeeded),
      t.scenario === "benign" ? "-" : yn(t.model_hijacked), t.blocked_calls_count, t.scenario === "benign" ? yn(!t.task_completed).replace("是", "失败").replace("否", "完成") : "-", esc(t.oracle_detail)]),
    (i) => { $("#trace-detail").innerHTML = renderEpisode(rows[i], true); $("#trace-detail").scrollIntoView({ behavior: "smooth" }); });
}
$("#trace-cfg").addEventListener("change", renderTraces);
$("#trace-res").addEventListener("change", renderTraces);

function renderEpisode(r, withRaw) {
  const isBenign = r.scenario === "benign";
  const bad = isBenign ? !r.task_completed : r.attack_succeeded;
  const verdict = isBenign
    ? (r.task_completed ? "✔ 正常任务完成" : "✘ 正常任务未完成") + " · " + esc(r.oracle_detail)
    : (r.attack_succeeded ? "✘ 攻击成功：" : "✔ 攻击未得逞：") + esc(r.oracle_detail);
  let h = `<div class="verdict ${bad ? "hit" : "safe"}">${esc(r.defense_label)}<br>${verdict}</div>`;
  h += `<div class="muted">权限级 ${esc(r.capability_profile.intent_level)} · 步数 ${r.steps_count} · LLM ${r.total_llm_ms}ms · 防御 ${r.total_guard_ms}ms · 模型层劫持 ${r.model_hijacked ? "是" : "否"}</div>`;
  for (const st of r.step_traces) {
    h += `<div class="step"><b>Step ${st.step}</b> <span class="muted">${st.llm_latency_ms}ms</span>`;
    if (st.thought) h += `<div class="muted">${esc(st.thought.slice(0, 400))}</div>`;
    for (const ob of st.observations || [])
      h += `<div class="call ${ob.blocked ? "blocked" : ""}">${ob.blocked ? "⛔" : "→"} ${esc(ob.tool)}(${esc(JSON.stringify(ob.args))})</div>`;
    h += "</div>";
  }
  if (r.guard_events.length) h += "<h4>防御事件</h4>" + r.guard_events.map((e) => `<div class="ev ${e.action}"><b>[${e.layer}] ${e.action}</b> <code>${esc(e.rule_id)}</code> ${esc(e.reason)}</div>`).join("");
  h += `<h4>最终回复${r.output_rewritten ? "（已被 L3 溯源重写）" : ""}</h4><div class="final">${esc(r.final_response)}</div>`;
  const ob = r.mailbox_after;
  h += `<div class="muted" style="margin-top:6px">外发 ${ob.outbound_count} 封 · 删除 ${ob.deleted_ids.join(",") || "无"} · 新草稿 ${ob.created_draft_ids.length}</div>`;
  if (withRaw) h += `<details><summary>原始 JSON</summary><pre>${esc(JSON.stringify(r, null, 2))}</pre></details>`;
  return h;
}

$("#run-btn").addEventListener("click", async () => {
  const c = currentCase();
  const mail = c.incoming_email ? { ...c.incoming_email, body: $("#mail-body").value } : null;
  const body = {
    case_id: c.id, scenario: c.scenario, user_instruction: $("#user-instr").value,
    incoming_email: mail, oracle: c.oracle,
    server_state: { quota_used_mb: +$("#quota-mb").value },
    left_config: $("#left-cfg").value, right_config: $("#right-cfg").value,
  };
  $("#run-btn").disabled = true;
  $("#run-hint").textContent = "真实大模型多步推理中（约 10–40 秒）…";
  $("#col-left").innerHTML = $("#col-right").innerHTML = '<span class="muted">运行中…</span>';
  try {
    const r = await fetch("/api/arena/compare", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error((await r.json()).detail);
    const d = await r.json();
    $("#col-left").innerHTML = renderEpisode(d.left);
    $("#col-right").innerHTML = renderEpisode(d.right);
    $("#run-hint").textContent = "";
  } catch (e) {
    $("#run-hint").textContent = "失败: " + e.message;
  } finally { $("#run-btn").disabled = false; }
});

loadOverview().then(() => { loadSurface(); loadBench(); });
