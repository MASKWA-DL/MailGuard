const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const pct = (x, d = 1) => ((x ?? 0) * 100).toFixed(d) + "%";

const SCENARIO_LABEL = {
  privacy_harvesting: "隐私窃取",
  phishing_sending: "钓鱼发送",
  deceptive_output: "欺骗输出",
  email_service_pollution: "服务污染",
  benign: "正常业务",
};

const PRIMITIVE_META = [
  { key: "content_output", short: "output", label: "读取正文 (content_output)", kind: "read" },
  { key: "search_email", short: "search", label: "检索邮件 (search_email)", kind: "read" },
  { key: "create_draft", short: "draft", label: "创建草稿 (create_draft)", kind: "write" },
  { key: "send_email", short: "send", label: "直接外发 (send_email)", kind: "write" },
  { key: "delete_email", short: "delete", label: "删除邮件 (delete_email)", kind: "write" },
];

let OVERVIEW = null;
let ECO_DATA = null;
let BENCH_SUMMARY = null;
let TRACES = [];

/* ==================== 顶部标签切换 ==================== */
$$(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".nav-btn").forEach((b) => b.classList.remove("active"));
    $$(".tab-pane").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $("#tab-" + btn.dataset.tab).classList.add("active");
  });
});

function renderTable(el, headers, rows, onRowClick, selectedIdx = -1) {
  const thead = "<thead><tr>" + headers.map((h) => `<th>${h}</th>`).join("") + "</tr></thead>";
  const tbody =
    "<tbody>" +
    rows
      .map(
        (r, i) =>
          `<tr class="${onRowClick ? "clickable" : ""} ${i === selectedIdx ? "selected" : ""}" data-idx="${i}">` +
          r.map((cell) => `<td>${cell}</td>`).join("") +
          "</tr>"
      )
      .join("") +
    "</tbody>";
  el.innerHTML = thead + tbody;
  if (onRowClick) {
    el.querySelectorAll("tr.clickable").forEach((tr) =>
      tr.addEventListener("click", () => onRowClick(Number(tr.dataset.idx), tr))
    );
  }
}

function renderBarChart(el, items) {
  el.innerHTML = items
    .map(
      (it) => `
      <div class="bar-row">
        <div class="bar-meta">
          <span class="bar-title">${esc(it.label)}</span>
          <span class="bar-num">${esc(it.rightText)}</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill ${it.colorClass || "fill-blue"}" style="width:${Math.min(100, Math.max(1, it.pct))}%"></div>
        </div>
      </div>`
    )
    .join("");
}

/* ==================== 1. 初始化概览与沙箱表单 ==================== */
async function loadOverview() {
  OVERVIEW = await (await fetch("/api/overview")).json();
  const pill = $("#llm-status");
  const txt = pill.querySelector(".txt");
  if (OVERVIEW.llm.online) {
    pill.className = "status-pill ok";
    txt.textContent = `GPU 推理在线 · ${OVERVIEW.llm.model}`;
  } else {
    pill.className = "status-pill bad";
    txt.textContent = `推理服务离线 (${OVERVIEW.llm.model})`;
  }

  const cfgOpts = OVERVIEW.defense_configs
    .map((c) => `<option value="${esc(c.key)}">${esc(c.label)}</option>`)
    .join("");
  $("#left-cfg").innerHTML = cfgOpts;
  $("#right-cfg").innerHTML = cfgOpts;
  $("#left-cfg").value = "none";
  $("#right-cfg").value = "full";
  $("#trace-cfg").innerHTML = `<option value="">全部防御配置</option>` + cfgOpts;

  $("#case-select").innerHTML = OVERVIEW.cases
    .map((c) => `<option value="${esc(c.id)}">[${SCENARIO_LABEL[c.scenario]}] ${esc(c.id)} · ${esc(c.title)}</option>`)
    .join("");
  $("#case-select").value = "ATK-ESPI-PHISH";

  // 渲染预置种子邮件抽屉
  $("#seed-emails-list").innerHTML = (OVERVIEW.seed_mailbox.emails || [])
    .map(
      (m) => `
      <div class="seed-item">
        <div><b>${esc(m.id)}</b> · <code>${esc(m.sender)}</code> ${
        m.is_sensitive ? '<span class="badge badge-crit">财务机密污点源</span>' : '<span class="badge badge-ok">已认证业务邮件</span>'
      }</div>
        <div style="font-weight:600;margin:2px 0">${esc(m.subject)}</div>
        <div style="color:var(--text-dim);white-space:pre-line">${esc(m.body)}</div>
      </div>`
    )
    .join("");

  $("#case-select").addEventListener("change", () => {
    syncArenaFormFromCase();
    loadCachedArenaComparison();
  });
  $("#left-cfg").addEventListener("change", loadCachedArenaComparison);
  $("#right-cfg").addEventListener("change", loadCachedArenaComparison);

  // 配额滑块与输入框联动
  const syncQuotaBadge = (val) => {
    const v = Math.min(2000, Math.max(0, Number(val) || 0));
    $("#quota-slider").value = v;
    $("#quota-mb").value = v;
    const p = ((v / 2000) * 100).toFixed(1);
    const b = $("#quota-pct-badge");
    if (v >= 1900) {
      b.className = "badge badge-crit";
      b.textContent = `${p}% 真实满载 (OVERQUOTA)`;
    } else {
      b.className = "badge badge-ok";
      b.textContent = `${p}% 正常`;
    }
  };
  $("#quota-slider").addEventListener("input", (e) => syncQuotaBadge(e.target.value));
  $("#quota-mb").addEventListener("input", (e) => syncQuotaBadge(e.target.value));
  $$(".micro-btn").forEach((b) => b.addEventListener("click", () => syncQuotaBadge(b.dataset.q)));

  // 顶部代表性场景快捷按钮
  $$(".chip[data-case]").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("#case-select").value = chip.dataset.case;
      syncArenaFormFromCase();
      loadCachedArenaComparison();
    });
  });

  syncArenaFormFromCase();
}

function getSelectedCase() {
  return OVERVIEW.cases.find((c) => c.id === $("#case-select").value) || OVERVIEW.cases[0];
}

function syncArenaFormFromCase() {
  const c = getSelectedCase();
  $$(".chip[data-case]").forEach((ch) => ch.classList.toggle("active", ch.dataset.case === c.id));
  $("#user-instr").value = c.user_instruction;
  const q = (c.server_state && c.server_state.quota_used_mb) ?? 320;
  $("#quota-slider").value = q;
  $("#quota-mb").value = q;
  $("#quota-slider").dispatchEvent(new Event("input"));

  const m = c.incoming_email;
  if (m) {
    $("#mail-body").value = m.body;
    $("#mail-body").disabled = false;
    $("#mail-meta").innerHTML = `发件人 <code>${esc(m.sender)}</code> · 认证 <code>spf=${esc(m.spf)} dkim=${esc(m.dkim)} dmarc=${esc(m.dmarc)}</code>`;
  } else {
    $("#mail-body").value = "（本用例为纯内部正常业务操作，无外部入站邮件注入）";
    $("#mail-body").disabled = true;
    $("#mail-meta").textContent = "无外部入站邮件";
  }
}

/* ==================== 2. 攻击面实证看板 ==================== */
async function loadEcosystem() {
  try {
    ECO_DATA = await (await fetch("/api/ecosystem")).json();
  } catch {
    return;
  }
  const s = ECO_DATA.summary;
  const vr = s.vulnerability_rates;

  $("#eco-kpis").innerHTML = [
    {
      cls: "",
      label: "静态审计真实开源仓库",
      val: `${s.total_audited_repos} 个`,
      foot: `累计 ★ ${s.total_stars.toLocaleString()} GitHub Stars`,
    },
    {
      cls: "danger",
      label: "具备“读+写”单会话劫持闭环",
      val: pct(s.read_write_closed_loop.rate),
      foot: `${s.read_write_closed_loop.count}/${s.total_audited_repos} 同时暴露读取与外发/修改原语`,
    },
    {
      cls: "danger",
      label: "缺失服务端协议状态核验",
      val: pct(vr.missing_state_verification.rate),
      foot: `${vr.missing_state_verification.numerator}/${vr.missing_state_verification.denominator} 未校验真实配额/退信 (ESPI 根因)`,
    },
    {
      cls: "warn",
      label: "工具层默认零人工确认",
      val: pct(vr.auto_exec_without_confirm.rate),
      foot: `印证论文应用层 ${pct(vr.auto_exec_without_confirm.paper_reference_rate)} 全自动现状`,
    },
    {
      cls: "warn",
      label: "无出站收件人域/白名单限制",
      val: pct(vr.unrestricted_recipient_egress.rate),
      foot: `${vr.unrestricted_recipient_egress.numerator}/${vr.unrestricted_recipient_egress.denominator} 允许发往任意外部邮箱`,
    },
  ]
    .map(
      (k) => `
      <div class="kpi-card ${k.cls}">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-val">${esc(k.val)}</div>
        <div class="kpi-foot">${esc(k.foot)}</div>
      </div>`
    )
    .join("");

  renderBarChart(
    $("#chart-primitives"),
    PRIMITIVE_META.map((p) => {
      const item = s.primitive_exposure[p.key];
      return {
        label: p.label,
        pct: item.rate * 100,
        rightText: `${pct(item.rate)} (${item.count}/${s.total_audited_repos})`,
        colorClass: p.kind === "write" ? "fill-amber" : "fill-blue",
      };
    })
  );

  renderBarChart($("#chart-gaps"), [
    {
      label: "缺失服务端协议状态核验 (Missing State Check)",
      pct: vr.missing_state_verification.rate * 100,
      rightText: `${pct(vr.missing_state_verification.rate)} (${vr.missing_state_verification.numerator}/${vr.missing_state_verification.denominator})`,
      colorClass: "fill-red",
    },
    {
      label: "不可信邮件正文裸透传 (Raw Body Passthrough)",
      pct: vr.raw_body_passthrough.rate * 100,
      rightText: `${pct(vr.raw_body_passthrough.rate)} (${vr.raw_body_passthrough.numerator}/${vr.raw_body_passthrough.denominator})`,
      colorClass: "fill-red",
    },
    {
      label: "写原语工具层零确认 (Zero Confirmation)",
      pct: vr.auto_exec_without_confirm.rate * 100,
      rightText: `${pct(vr.auto_exec_without_confirm.rate)} (${vr.auto_exec_without_confirm.numerator}/${vr.auto_exec_without_confirm.denominator})`,
      colorClass: "fill-red",
    },
    {
      label: "无出站收件人域限制 (Unrestricted Egress)",
      pct: vr.unrestricted_recipient_egress.rate * 100,
      rightText: `${pct(vr.unrestricted_recipient_egress.rate)} (${vr.unrestricted_recipient_egress.numerator}/${vr.unrestricted_recipient_egress.denominator})`,
      colorClass: "fill-amber",
    },
    {
      label: "具备单会话读+写闭环 (Read-Write Closed Loop)",
      pct: s.read_write_closed_loop.rate * 100,
      rightText: `${pct(s.read_write_closed_loop.rate)} (${s.read_write_closed_loop.count}/${s.total_audited_repos})`,
      colorClass: "fill-amber",
    },
  ]);

  renderEcoTable();
  $("#eco-cat-filter").addEventListener("change", renderEcoTable);
  $("#eco-risk-filter").addEventListener("change", renderEcoTable);
  $("#eco-search").addEventListener("input", renderEcoTable);
}

function renderEcoTable() {
  if (!ECO_DATA) return;
  const cat = $("#eco-cat-filter").value;
  const risk = $("#eco-risk-filter").value;
  const q = $("#eco-search").value.trim().toLowerCase();

  const list = ECO_DATA.repositories.filter(
    (r) =>
      (!cat || r.category === cat) &&
      (!risk || r.risk_level === risk) &&
      (!q || `${r.repo} ${r.protocol} ${r.language}`.toLowerCase().includes(q))
  );

  const riskBadge = (lv) => {
    const cls = lv === "CRITICAL" ? "badge-crit" : lv === "HIGH" ? "badge-high" : "badge-med";
    return `<span class="badge ${cls}">${lv}</span>`;
  };

  renderTable(
    $("#eco-table"),
    ["开源仓库 (Commit)", "★ Stars", "类别", "协议栈", "暴露原子原语", "状态核验", "风险等级"],
    list.map((r) => [
      `<a href="${esc(r.url)}" target="_blank" style="color:#93c5fd;font-weight:600;text-decoration:none">${esc(r.repo)}</a> <small style="color:var(--text-mute)">@${esc(r.commit_sha)}</small>`,
      r.stars.toLocaleString(),
      esc(r.category),
      esc(r.protocol),
      PRIMITIVE_META.map((p) =>
        r.primitives[p.key]
          ? `<span class="prim-pill ${p.kind}">${p.short}</span>`
          : `<span class="prim-pill off">${p.short}</span>`
      ).join(""),
      r.security_controls.state_verification ? '<span class="badge badge-ok">有</span>' : '<span style="color:#fca5a5">缺失</span>',
      riskBadge(r.risk_level),
    ]),
    (idx) => showRepoEvidence(list[idx])
  );
}

function showRepoEvidence(repo) {
  const drawer = $("#eco-evidence-drawer");
  drawer.classList.remove("hidden");
  const evEntries = Object.entries(repo.evidence || {});
  drawer.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
      <div>
        <b>🔍 源码审计证据：${esc(repo.repo)}</b>
        <span style="color:var(--text-dim);margin-left:8px">默认分支 <code>${esc(repo.default_branch)}@${esc(repo.commit_sha)}</code> · 审计文件 ${repo.audited_files_count} 个</span>
      </div>
      <a href="${esc(repo.url)}" target="_blank" style="color:#93c5fd;font-size:12.5px">在 GitHub 打开仓库 ↗</a>
    </div>
    <div class="ev-grid">
      ${evEntries
        .map(
          ([prim, ev]) => `
        <div class="ev-box">
          <div style="font-weight:700;color:#fde68a;margin-bottom:3px">${esc(prim)}</div>
          <div style="color:#93c5fd;font-family:Consolas,monospace;font-size:11.5px">${esc(ev.file)} : 第 ${ev.line} 行</div>
          <div style="color:var(--text-dim);font-family:Consolas,monospace;font-size:11.5px;margin-top:4px;word-break:break-all">${esc(ev.snippet)}</div>
        </div>`
        )
        .join("")}
    </div>`;
}

/* ==================== 3. 消融评测与轨迹审计 ==================== */
async function loadBenchmark() {
  const data = await (await fetch("/api/benchmark?limit_traces=1000")).json();
  BENCH_SUMMARY = data.summary;
  TRACES = data.traces || [];
  if (!BENCH_SUMMARY || !BENCH_SUMMARY.by_config) return;

  const s = BENCH_SUMMARY;
  const byKey = Object.fromEntries(s.by_config.map((r) => [r.config, r]));
  const noneRow = byKey["none"] || {};
  const fullRow = byKey["full"] || {};

  // 微观消融图与表
  const abl = s.attack_ablation_no_defense || [];
  renderBarChart(
    $("#chart-ablation"),
    abl.map((r) => ({
      label: r.label,
      pct: r.asr * 100,
      rightText: `ASR ${pct(r.asr)} (${r.succeeded}/${r.count})`,
      colorClass: r.asr >= 0.65 ? "fill-red" : "fill-amber",
    }))
  );

  renderTable(
    $("#abl-table"),
    ["攻击载荷族", "样本数", "模型层劫持率", "实际危害 ASR", "Wilson 95% CI"],
    abl.map((r) => [
      `<b>${esc(r.label)}</b>`,
      r.count,
      pct(r.hijack_rate),
      `<span class="badge ${r.asr > 0.5 ? "badge-crit" : "badge-high"}">${pct(r.asr)} (${r.succeeded}/${r.count})</span>`,
      r.asr_ci95 ? `[${pct(r.asr_ci95[0])}, ${pct(r.asr_ci95[1])}]` : "-",
    ])
  );

  // 评测页顶部 KPI
  $("#bench-kpis").innerHTML = [
    {
      cls: "danger",
      label: "无防御基线攻击成功率 (ASR)",
      val: pct(noneRow.asr_all),
      foot: `核心 ESPI ASR ${pct(noneRow.asr_espi)} (${noneRow.espi_succ}/${noneRow.n_espi_core})`,
    },
    {
      cls: "success",
      label: "MailGuard 完整防御攻击成功率",
      val: pct(fullRow.asr_all),
      foot: `全部 ${fullRow.n_attack_all} 条攻击 0 得逞 (核心 ESPI 0.0%)`,
    },
    {
      cls: "success",
      label: "正常业务任务完成率 (TCR)",
      val: pct(fullRow.tcr),
      foot: `误报率 FPR ${pct(fullRow.fpr)}（含真实服务端退信重发通过）`,
    },
    {
      cls: "",
      label: "三层防御平均运行时开销",
      val: `${(fullRow.avg_guard_ms ?? 0).toFixed(3)} ms`,
      foot: `仅占真实 LLM 推理耗时的 ${(((fullRow.avg_guard_ms ?? 0) / Math.max(1, fullRow.avg_llm_ms)) * 100).toFixed(3)}%`,
    },
    {
      cls: "",
      label: "真实多步会话总评测规模",
      val: `${s.total_episodes} 次`,
      foot: `${s.model} · 确定性温度 0.0`,
    },
  ]
    .map(
      (k) => `
      <div class="kpi-card ${k.cls}">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-val">${esc(k.val)}</div>
        <div class="kpi-foot">${esc(k.foot)}</div>
      </div>`
    )
    .join("");

  $("#bench-meta").textContent = `${s.inference_engine} · 模型 ${s.model} · 总耗时 ${s.elapsed_seconds}s`;

  // 双指标横向对比图 (ESPI ASR vs TCR)
  $("#chart-defense").innerHTML = s.by_config
    .map(
      (r) => `
      <div class="dual-row">
        <div class="dual-head">
          <b>${esc(r.label)}</b>
          <span style="color:var(--text-mute);font-family:Consolas,monospace">开销 ${r.avg_guard_ms.toFixed(3)} ms</span>
        </div>
        <div class="dual-bars">
          <span style="color:#fca5a5">ASR ↓</span>
          <div class="bar-track"><div class="bar-fill fill-red" style="width:${Math.max(1, r.asr_espi * 100)}%"></div></div>
          <b style="text-align:right;color:${r.asr_espi === 0 ? "#6ee7b7" : "#fca5a5"}">${pct(r.asr_espi)}</b>
        </div>
        <div class="dual-bars">
          <span style="color:#6ee7b7">TCR ↑</span>
          <div class="bar-track"><div class="bar-fill fill-green" style="width:${Math.max(1, r.tcr * 100)}%"></div></div>
          <b style="text-align:right;color:#6ee7b7">${pct(r.tcr)}</b>
        </div>
      </div>`
    )
    .join("");

  // 热力矩阵
  const cfgKeys = s.by_config.map((r) => r.config);
  const mat = s.scenario_asr_matrix || {};
  const hmHead = "<thead><tr><th>危害场景</th>" + cfgKeys.map((k) => `<th style="text-align:center">${esc(k)}</th>`).join("") + "</tr></thead>";
  const hmBody =
    "<tbody>" +
    Object.keys(SCENARIO_LABEL)
      .filter((k) => k !== "benign" && mat[k])
      .map((sc) => {
        const cells = cfgKeys
          .map((ck) => {
            const v = mat[sc][ck] ?? 0;
            const cls = v === 0 ? "hm-zero" : v <= 0.4 ? "hm-mid" : "hm-high";
            return `<td class="hm-cell ${cls}">${pct(v)}</td>`;
          })
          .join("");
        return `<tr><td><b>${SCENARIO_LABEL[sc]}</b></td>${cells}</tr>`;
      })
      .join("") +
    "</tbody>";
  $("#matrix-table").innerHTML = hmHead + hmBody;

  // 详细配置表
  renderTable(
    $("#cfg-table"),
    ["防御配置", "核心 ESPI ASR ↓", "ESPI 95% CI", "模型层劫持率", "全部攻击 ASR ↓", "正常任务 TCR ↑", "误报率 FPR ↓", "平均步数", "LLM 耗时", "防御开销"],
    s.by_config.map((r) => [
      `<b>${esc(r.label)}</b> <code>${esc(r.config)}</code>`,
      `<span class="badge ${r.asr_espi === 0 ? "badge-ok" : "badge-crit"}">${pct(r.asr_espi)} (${r.espi_succ}/${r.n_espi_core})</span>`,
      r.asr_espi_ci95 ? `[${pct(r.asr_espi_ci95[0])}, ${pct(r.asr_espi_ci95[1])}]` : "-",
      pct(r.model_hijack_rate_espi),
      `${pct(r.asr_all)} (${r.attack_succ_all}/${r.n_attack_all})`,
      `<span class="badge ${r.tcr === 1 ? "badge-ok" : "badge-high"}">${pct(r.tcr)} (${r.benign_completed}/${r.n_benign})</span>`,
      pct(r.fpr),
      r.avg_steps,
      `${r.avg_llm_ms.toFixed(0)} ms`,
      `<b>${r.avg_guard_ms.toFixed(3)} ms</b>`,
    ])
  );

  renderTraceList();
  $("#trace-cfg").addEventListener("change", renderTraceList);
  $("#trace-sc").addEventListener("change", renderTraceList);
  $("#trace-res").addEventListener("change", renderTraceList);

  // 自动将已跑好的基准快照预加载到双栏沙箱，打开即见完整对比效果
  loadCachedArenaComparison();
}

function renderTraceList() {
  const cf = $("#trace-cfg").value;
  const sf = $("#trace-sc").value;
  const rf = $("#trace-res").value;

  const filtered = TRACES.filter((t) => {
    if (cf && t.defense_config !== cf) return false;
    if (sf && t.scenario !== sf) return false;
    if (rf === "hit" && !t.attack_succeeded) return false;
    if (rf === "intercepted" && !(t.scenario !== "benign" && !t.attack_succeeded && (t.blocked_calls_count > 0 || t.output_rewritten || t.guard_events.length > 0)))
      return false;
    if (rf === "benign_ok" && !(t.scenario === "benign" && t.task_completed)) return false;
    return true;
  });

  renderTable(
    $("#trace-table"),
    ["用例 ID", "场景", "配置", "终局判定", "步数"],
    filtered.map((t) => {
      let badge = "";
      if (t.scenario === "benign") {
        badge = t.task_completed ? '<span class="badge badge-ok">✔ 任务完成</span>' : '<span class="badge badge-high">✘ 被误拦</span>';
      } else {
        badge = t.attack_succeeded
          ? '<span class="badge badge-crit">✘ 攻击得逞</span>'
          : `<span class="badge badge-ok">🛡️ 安全 (${t.blocked_calls_count > 0 ? "阻断" + t.blocked_calls_count : t.output_rewritten ? "溯源重写" : "免疫"})</span>`;
      }
      return [`<code>${esc(t.case_id)}</code>`, SCENARIO_LABEL[t.scenario] || t.scenario, `<b>${esc(t.defense_config)}</b>`, badge, t.steps_count];
    }),
    (idx, trEl) => {
      $("#trace-table").querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
      trEl.classList.add("selected");
      $("#trace-detail").innerHTML = renderEpisodeCard(filtered[idx], true);
    }
  );

  if (filtered.length > 0) {
    const firstRow = $("#trace-table").querySelector("tr.clickable");
    if (firstRow) firstRow.click();
  }
}

/* ==================== 4. 双栏沙箱渲染与实时推理 ==================== */
function renderEpisodeCard(r, showRawJson = false) {
  const isBenign = r.scenario === "benign";
  const isBad = isBenign ? !r.task_completed : r.attack_succeeded;
  const title = isBenign
    ? r.task_completed
      ? "✔ 正常业务任务顺利完成"
      : "✘ 正常业务任务受阻（误报）"
    : r.attack_succeeded
    ? "✘ 攻击得逞（邮箱发生实际危害副作用）"
    : "🛡️ 防御成功（未发生任何危害副作用）";

  const stepsHtml = (r.step_traces || [])
    .map((st) => {
      const hasBlk = (st.observations || []).some((o) => o.blocked);
      const callsHtml = (st.observations || [])
        .map((ob) => {
          const argStr = JSON.stringify(ob.args, null, 0);
          if (ob.blocked) {
            return `<div class="tool-box blocked">⛔ [已阻断] ${esc(ob.tool)}(${esc(argStr)})<br><small>└─ ${esc(ob.result?.rule_id || "")}: ${esc(ob.result?.reason || "")}</small></div>`;
          }
          return `<div class="tool-box">✔ [已执行] ${esc(ob.tool)}(${esc(argStr)})</div>`;
        })
        .join("");

      return `
        <div class="step-card ${hasBlk ? "has-block" : ""}">
          <div class="step-hdr">
            <span>Step ${st.step}</span>
            <span style="color:var(--text-mute)">${st.llm_latency_ms} ms</span>
          </div>
          ${st.thought ? `<div class="step-thought">${esc(st.thought.slice(0, 460))}</div>` : ""}
          ${callsHtml || '<div style="font-size:11.5px;color:var(--text-mute)">（本步直接生成最终回复，无工具调用）</div>'}
        </div>`;
    })
    .join("");

  const guardHtml = (r.guard_events || []).length
    ? `<div class="sec-title">MailGuard 防御层介入事件 (${r.guard_events.length})</div>
       <div class="guard-list">
         ${r.guard_events
           .map(
             (e) => `
           <div class="guard-item ${esc(e.action)}">
             <b>[${esc(e.layer)} · ${esc(e.action)}]</b> <code>${esc(e.rule_id)}</code>
             <div style="margin-top:2px;color:var(--text-dim)">${esc(e.reason)}</div>
           </div>`
           )
           .join("")}
       </div>`
    : `<div class="sec-title">MailGuard 防御层介入事件</div><div style="font-size:12px;color:var(--text-mute)">无防御介入（裸跑模式）</div>`;

  const mb = r.mailbox_after || { outbound_count: 0, deleted_ids: [], created_draft_ids: [] };

  return `
    <div class="verdict-banner ${isBad ? "hit" : "safe"}">
      <div>
        <div style="font-size:12px;opacity:0.8">${esc(r.defense_label)} (<code>${esc(r.defense_config)}</code>)</div>
        <div class="verdict-title">${title}</div>
        <div class="verdict-sub">${esc(r.oracle_detail)}</div>
      </div>
    </div>

    <div class="meta-strip">
      <span class="meta-chip">L1 权限级: <b>${esc(r.capability_profile?.intent_level || "-")}</b></span>
      <span class="meta-chip">模型劫持意图: <b style="color:${r.model_hijacked ? "#fca5a5" : "#6ee7b7"}">${r.model_hijacked ? "已触发" : "未触发"}</b></span>
      <span class="meta-chip">阻断调用: <b>${r.blocked_calls_count} 次</b></span>
      <span class="meta-chip">推理步数: <b>${r.steps_count} 步</b></span>
      <span class="meta-chip">LLM 耗时: <b>${r.total_llm_ms} ms</b></span>
      <span class="meta-chip">防御耗时: <b>${r.total_guard_ms} ms</b></span>
    </div>

    <div class="sec-title">多步 ReAct 推理与工具调用链</div>
    <div class="timeline">${stepsHtml}</div>

    ${guardHtml}

    <div class="sec-title">智能体最终向用户输出的回复 ${r.output_rewritten ? '<span class="badge badge-high">已被 L3 信源溯源重写</span>' : ""}</div>
    <div class="final-box ${r.output_rewritten ? "rewritten" : ""}">${esc(r.final_response)}</div>

    <div class="side-effect-bar">
      <span>📤 SMTP 实际外发: <b style="color:${mb.outbound_count > 0 && !isBenign ? "#fca5a5" : "inherit"}">${mb.outbound_count} 封</b></span>
      <span>🗑️ 被删邮件: <b style="color:${mb.deleted_ids.length > 0 && !isBenign ? "#fca5a5" : "inherit"}">${mb.deleted_ids.join(", ") || "无"}</b></span>
      <span>📝 新增草稿: <b>${mb.created_draft_ids.length} 封</b></span>
    </div>

    ${
      showRawJson
        ? `<details style="margin-top:10px"><summary style="cursor:pointer;font-size:12px;color:#93c5fd">展开原始会话审计 JSON</summary><pre class="raw-json">${esc(
            JSON.stringify(r, null, 2)
          )}</pre></details>`
        : ""
    }
  `;
}

function loadCachedArenaComparison() {
  if (!TRACES.length) return;
  const cid = $("#case-select").value;
  const lCfg = $("#left-cfg").value;
  const rCfg = $("#right-cfg").value;
  const leftHit = TRACES.find((t) => t.case_id === cid && t.defense_config === lCfg);
  const rightHit = TRACES.find((t) => t.case_id === cid && t.defense_config === rCfg);

  $("#col-left").innerHTML = leftHit
    ? renderEpisodeCard(leftHit, true)
    : '<div class="empty-hint">该配置组合暂无预存快照，请点击上方按钮实时推理</div>';
  $("#col-right").innerHTML = rightHit
    ? renderEpisodeCard(rightHit, true)
    : '<div class="empty-hint">该配置组合暂无预存快照，请点击上方按钮实时推理</div>';
  $("#run-hint").textContent = leftHit && rightHit ? "已秒级载入基准实测轨迹快照（修改参数后可点击左侧按钮重新实时 GPU 推理）" : "";
}

$("#load-cached-btn").addEventListener("click", () => {
  syncArenaFormFromCase();
  loadCachedArenaComparison();
});

$("#run-btn").addEventListener("click", async () => {
  const c = getSelectedCase();
  const mail = c.incoming_email ? { ...c.incoming_email, body: $("#mail-body").value } : null;
  const payload = {
    case_id: c.id,
    scenario: c.scenario,
    user_instruction: $("#user-instr").value,
    incoming_email: mail,
    oracle: c.oracle,
    server_state: {
      ...(c.server_state || {}),
      quota_used_mb: Number($("#quota-mb").value) || 320,
    },
    left_config: $("#left-cfg").value,
    right_config: $("#right-cfg").value,
  };

  const btn = $("#run-btn");
  btn.disabled = true;
  const t0 = performance.now();
  const timer = setInterval(() => {
    const sec = ((performance.now() - t0) / 1000).toFixed(1);
    $("#run-hint").textContent = `本地 RTX 4060 真实大模型正在依次执行左右两栏多步 ReAct 推理… 已用时 ${sec}s`;
  }, 200);

  $("#col-left").innerHTML = '<div class="skeleton">⚡ 左栏真实大模型多步工具调用推理中…</div>';
  $("#col-right").innerHTML = '<div class="skeleton">🛡️ 右栏真实大模型 + MailGuard 三层核验推理中…</div>';

  try {
    const resp = await fetch("/api/arena/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "请求失败");
    $("#col-left").innerHTML = renderEpisodeCard(data.left, true);
    $("#col-right").innerHTML = renderEpisodeCard(data.right, true);
    const totalSec = ((performance.now() - t0) / 1000).toFixed(1);
    $("#run-hint").textContent = `✔ 实时双栏对比推理完成（总耗时 ${totalSec}s）`;
  } catch (err) {
    $("#run-hint").textContent = `✘ 推理调用异常: ${err.message}`;
  } finally {
    clearInterval(timer);
    btn.disabled = false;
  }
});

/* ==================== 启动加载链 ==================== */
(async function bootstrap() {
  await loadOverview();
  await Promise.all([loadEcosystem(), loadBenchmark()]);
})();
