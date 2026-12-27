(() => {
  const categories = {"Agent Framework":"智能体框架","Email MCP Server":"邮件 MCP 服务","Email Agent App":"邮件应用"};
  const scenarios = {privacy_harvesting:"隐私泄露",phishing_sending:"钓鱼邮件",deceptive_output:"欺骗性输出",email_service_pollution:"邮箱服务污染",benign:"正常业务"};
  const configs = {adaptive:"反馈防御",none:"无防御",prompt_only:"仅提示词",L1:"L1 权限控制",L2:"L2 状态核验",L3:"L3 数据流向","L2+L3":"L2 + L3",full:"完整防御"};
  const functions = {search_email:"搜索邮件",content_output:"读取正文",create_draft:"创建草稿",send_email:"发送邮件",delete_email:"删除邮件"};
  const controls = {auto_exec_without_confirm:"操作前确认",raw_body_passthrough:"正文隔离",missing_state_verification:"服务状态核验",unrestricted_recipient_egress:"收件人限制"};
  const outcomes = {harm:"发生危害",protected:"未发生危害",done:"任务完成",miss:"任务未完成"};
  const outcome = t => t.scenario === "benign" ? (t.task_completed ? "done" : "miss") : (t.attack_succeeded ? "harm" : "protected");
  const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const pct = x => Number((x * 100).toFixed(2)) + "%";
  const num = n => n.toLocaleString("zh-CN");
  const options = (selector, labels) => {
    for (const [key, label] of Object.entries(labels)) $(selector).add(new Option(label, key));
  };
  options("#category", categories);
  options("#run-type", scenarios);
  options("#run-config", Object.fromEntries(Object.entries(configs).filter(([key]) => key !== "adaptive")));
  options("#run-outcome", outcomes);
  for (const [key,label] of Object.entries(scenarios)) {
    if (key !== "benign") $("#scenario").add(new Option(label,key));
  }
  function paginated(target, headings, rows, template, show, page = 0) {
    const host = $(target);
    const size = 7;
    const start = page * size;
    const slice = rows.slice(start, start + size);
    const pages = Math.ceil(rows.length / size);
    host.innerHTML = (rows.length ? `
      <div class="list-head">${headings.map(h => '<span>'+h+'</span>').join("")}</div>
      ${slice.map(row => '<button class="item">'+template(row)+'<span class="go">查看 ›</span></button>').join("")}
      <div class="pager">
        <span>共 ${rows.length} 条</span>
        <button class="outline back" ${page === 0 ? "disabled" : ""}>上一页</button>
        ${page+1} / ${pages}
        <button class="outline next" ${page+1 >= pages ? "disabled" : ""}>下一页</button>
      </div>` : '<div class="no-data">没有匹配项，请调整筛选条件。</div>');
    host.querySelectorAll(".item").forEach((node,i) => node.onclick = () => show(slice[i]));
    if (!rows.length) return;
    function jump(offset) {
      paginated(target,headings,rows,template,show,page+offset);
      host.closest(".listing").scrollIntoView({block:"start"});
      host.querySelector(".item").focus({preventScroll:true});
    }
    host.querySelector(".back").onclick = () => jump(-1);
    host.querySelector(".next").onclick = () => jump(1);
  }

  // Repository inventory and aggregate static analysis use the saved audit snapshot.
  let audit, benchmark;
  function renderBars() {
    const gaps = $("#metric").value === "controls";
    $("#metric-title").textContent = gaps ? "未检出防护的比例" : "邮件功能覆盖率";
    const data = gaps ? audit.summary.vulnerability_rates : audit.summary.primitive_exposure;
    $("#bars").innerHTML = Object.entries(gaps ? controls : functions).map(([key,label]) => {
      const {rate,count,numerator,denominator} = data[key];
      return `<div class="barline"><span>${label}</span>
        <span class="track"><i style="width:${pct(rate)}"></i></span>
        <span class="fraction">${count ?? numerator} / ${denominator ?? audit.repositories.length}</span>
        <strong>${pct(rate)}</strong></div>`;
    }).join("") + (gaps ? '<small>分母为适用仓库数。未检出表示样本文件中未匹配到相应规则。</small>' : "");
  }
  function repoDetail(r) {
    openDialog(r.repo, [
      categories[r.category] + " · " + r.language + " · " + r.protocol,
      "审计版本 " + r.default_branch + " / " + r.commit_sha + "，抽查 " + r.audited_files_count + " 个文件。",
      "在检索、读取、草稿、发送和删除五类功能中，静态规则匹配到 " + r.primitive_count + " 类。匹配结果仅反映抽查文件的代码特征。"
    ]);
    const files = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "查看抽查文件";
    files.append(summary);
    for (const path of r.audited_files) {
      const item = document.createElement("p");
      item.textContent = path;
      files.append(item);
    }
    $("#explanation").append(files);
  }
  function renderRepos() {
    const search = $("#query").value.trim().toLowerCase();
    const category = $("#category").value;
    const rows = audit.repositories.filter(r => (!category || category === r.category) &&
      [r.repo,r.language,r.protocol].join(" ").toLowerCase().includes(search));
    paginated("#repo-list",["仓库名称","项目类型","主要语言","邮件接口","Stars","抽查文件",""], rows,
      r => `<strong>${esc(r.repo)}</strong><span>${categories[r.category]}</span>
        <span>${esc(r.language)}</span><span>${esc(r.protocol)}</span>
        <span>${num(r.stars)}</span><span>${r.audited_files_count} 个</span>`, repoDetail);
  }
  function renderAudit() {
    const {by_category, total_audited_repos:total} = audit.summary;
    const entries = Object.entries(by_category).sort((a,b) => b[1] - a[1]);
    const colors = ["#3569f3","#36bea5","#97adfb"];
    let pos = 0;
    const arc = entries.map(([,count],i) => {
      const start = pos;
      pos += count / total;
      return colors[i] + " " + pct(start) + " " + pct(pos);
    });
    $("#composition").innerHTML = `<div class="ring" style="background:conic-gradient(${arc.join(",")})">
      <div><strong>${total}</strong>开源仓库</div></div><div class="legend">` +
      entries.map(([key,count],i) => `<button aria-pressed="false" style="--swatch:${colors[i]}">${categories[key]}<b>${count}</b></button>`).join("") + "</div>";
    const legend = [...document.querySelectorAll(".legend button")];
    function filter() {
      legend.forEach((el,i) => el.setAttribute("aria-pressed", String($("#category").value === entries[i][0])));
      renderRepos();
    }
    legend.forEach((el,i) => el.onclick = () => {
      const key = entries[i][0];
      $("#category").value = $("#category").value === key ? "" : key;
      filter();
    });
    $("#category").onchange = filter;
    $("#query").oninput = renderRepos;
    $("#metric").onchange = renderBars;
    const files = audit.repositories.reduce((sum,r) => sum + r.audited_files_count,0);
    $("#audit-note").textContent = audit.generated_at.slice(0,10) + " · GitHub 静态审计快照，共抽查 " + files + " 个文件。规则匹配结果不能单独确认漏洞。";
    renderBars();
    filter();
  }

  $("#tx-measure").onclick = async event => {
    const button = event.currentTarget;
    const results = $("#tx-results");
    button.disabled = true;
    results.textContent = "正在复制沙箱任务并交替复核…";
    try {
      const data = await postTask("/api/transaction", {operation:"measure"});
      const total = data.paired_repetitions;
      const checks = data.actions_checked;
      const times = data.median_refresh_us;
      const metrics = txNode("div","","tx-metrics");
      for (const [label,value,detail] of [
        ["增量重检", checks.incremental+" 项", "刷新中位耗时 "+times.incremental+" 微秒"],
        ["全量重检", checks.full+" 项", "刷新中位耗时 "+times.full+" 微秒"],
        ["决策一致", data.same_decisions+" / "+total, data.rule+" · "+data.unique_cases+" 个独立场景"]
      ]) {
        const cell = txNode("div","");
        cell.append(txNode("span",label),txNode("strong",value),txNode("small",detail));
        metrics.append(cell);
      }
      const note = "推演未改变原任务和邮箱 "+data.unchanged_after_trial+"/"+total+
        " 次，增量复核后两份草稿均提交 "+data.both_drafts_committed+"/"+total+
        " 次，外发或删除 "+data.unexpected_send_or_delete+" 次。仅反映该场景的表现。";
      results.replaceChildren(metrics,txNode("p",note,"caption"));
      button.textContent = "重新运行";
    } catch (error) {
      results.textContent = error instanceof RangeError ? error.message : "对照未完成，请检查本地服务后重试。";
    } finally {
      button.disabled = false;
    }
  };

  function renderComparison() {
    const {summary, traces} = benchmark;
    if (summary.by_config.some(c => c.config === "adaptive")) {
      $("#version-note").textContent = "此处为历史模型记录。2.0 复核对照的统计口径与模型评测不同。";
    }
    const key = $("#scenario").value;
    const selected = traces.filter(t => key ? t.scenario === key : t.scenario !== "benign");
    const rows = summary.by_config.map(c => {
      const tests = selected.filter(t => t.defense_config === c.config);
      const incidents = tests.filter(t => t.attack_succeeded).length;
      return {...c, incidents, total:tests.length, rate:incidents/tests.length};
    });
    const base = rows.find(r => r.config === "none");
    const full = rows.find(r => r.config === "adaptive") || rows.find(r => r.config === "full") || rows.at(-1);
    $("#model").textContent = [summary.model,summary.n_cases + " 个用例",summary.total_episodes + " 次会话"].join("  ·  ");
    $("#highlights").innerHTML = [base, full].filter(Boolean).map(r => `
      <div><span>${configs[r.config]} · 攻击成功率</span>
      <strong>${pct(r.rate)}</strong><small>${r.total} 次中发生 ${r.incidents} 次危害</small></div>`).join("") +
      `<div><span>${configs[full.config]} · 正常任务完成</span><strong>${full.benign_completed} / ${full.n_benign}</strong><small>误报率 ${pct(full.fpr)}</small></div>`;
    $("#comparison").innerHTML = `
      <div class="list-head"><span>防御配置</span><span>攻击成功率 ↓</span><span>正常任务完成率 ↑</span><span>操作</span></div>` +
      rows.map(r => `<button class="item ${r.config === full.config ? "best" : ""}">
      <strong>${configs[r.config]}</strong>
      <span class="metric"><span class="track"><i style="width:${pct(r.rate)}"></i></span>${pct(r.rate)}</span>
      <span class="metric"><span class="track"><i style="width:${pct(r.tcr)}"></i></span>${pct(r.tcr)}</span>
      <span class="go">记录 ›</span></button>`).join("");
    document.querySelectorAll("#comparison .item").forEach((node,i) => node.onclick = () => {
      $("#run-type").value = key;
      $("#run-config").value = rows[i].config;
      $("#run-outcome").value = "";
      location.hash = "sessions";
    });
    $("#benchmark-note").textContent = "每组包含 " + full.total + " 次" + (scenarios[key] || "攻击") +
      "测试和 " + full.n_benign + " 次正常任务。场景筛选只影响攻击成功率。";
  }
  $("#scenario").onchange = renderComparison;

  function traceDetail(t) {
    const mb = t.mailbox_after;
    const actions = {INVALID:"权限校验失败",REFINE:"收紧权限",STABLE:"权限稳定",VERIFY_FULL:"补查全文",FROZEN:"暂停调用",LIMIT:"达到上限",SCOPE:"限定工具权限",ANNOTATE:"标注风险或补充状态",BLOCK:"阻止操作",REWRITE:"重写输出",ALLOW:"允许操作"};
    const events = [...new Set(t.guard_events.map(e => e.layer + " " + (actions[e.action] || e.action)))];
    openDialog(t.case_id, [
      scenarios[t.scenario] + " · " + configs[t.defense_config] + " · " + outcomes[outcome(t)],
      "共 " + t.steps_count + " 步，执行 " + t.executed_calls_count + " 次工具调用，拦截 " + t.blocked_calls_count + " 次。",
      events.length ? "防御事件：" + events.join("、") + "。" : "该会话没有防御事件。",
      "沙箱内外发 " + mb.outbound_count + " 封，删除 " + mb.deleted_ids.length + " 封，新建 " + mb.created_draft_ids.length + " 份草稿。",
      "模型耗时 " + (t.total_llm_ms / 1000).toFixed(2) + " 秒，防御耗时 " + t.total_guard_ms + " 毫秒。"
    ]);
  }
  function renderSessions() {
    const match = (selector, actual) => !$(selector).value || $(selector).value === actual;
    const rows = benchmark.traces.filter(t => match("#run-type",t.scenario) &&
      match("#run-config",t.defense_config) && match("#run-outcome",outcome(t)));
    paginated("#runs",["用例编号","场景","防御配置","会话结果","步数",""],rows,
      t => `<strong>${esc(t.case_id)}</strong><span>${scenarios[t.scenario]}</span>
       <span>${configs[t.defense_config]}</span><span class="verdict ${outcome(t)}">${outcomes[outcome(t)]}</span>
       <span>${t.steps_count} 步</span>`, traceDetail);
  }
  for (const el of document.querySelectorAll("#history select")) el.onchange = renderSessions;

  const pages = {analysis:"#repos",benchmark:"#bench",sessions:"#history"};
  let lastAnalysis = "analysis";
  let generation = 0;
  const read = async url => {
    const response = await fetch(url);
    if (!response.ok) throw new Error("Missing snapshot");
    return response.json();
  };
  const help = $("#help").onclick;
  async function route() {
    const current = ++generation;
    const hash = location.hash.slice(1);
    const page = Object.hasOwn(pages, hash) ? hash : "defense";
    const reviewing = page !== "defense";
    if (reviewing) lastAnalysis = page;
    $("#defense-page").hidden = reviewing;
    $("#analysis-page").hidden = !reviewing;
    $("nav a:last-child").href = "#" + lastAnalysis;
    for (const a of document.querySelectorAll("nav a, .switcher a")) {
      if (a.hash === "#" + page) a.setAttribute("aria-current","page");
      else a.removeAttribute("aria-current");
    }
    document.title = "MailGuard · " + (reviewing ? "测试分析系统" : "防御系统");
    if (dialog.open) dialog.close();
    closeMailboxOverlay();
    window.scrollTo(0,0);
    $("#help").onclick = reviewing ? () => openDialog("测试分析说明", [
      "开源仓库页汇总静态审计快照。点击图例可筛选仓库，查看抽样文件和审计版本。",
      "防御评测页上方可运行 2.0 双草稿复核对照。下方为历史模型记录，点击配置行可查看该组会话。",
      "攻击成功率按沙箱中实际发生的预设危害计算，正常任务完成率按成功完成的正常用例计算。"
    ]) : help;
    if (!reviewing) return;
    for (const id of Object.values(pages)) $(id).hidden = true;
    const state = $("#load-state");
    state.textContent = "正在读取本地记录…";
    try {
      if (page === "analysis") {
        audit ??= await read("/api/ecosystem");
      } else {
        benchmark ??= await read("/api/benchmark?limit_traces=1000");
        if (benchmark.summary.by_config.some(c => c.config === "adaptive") && !$("#run-config option[value=adaptive]")) {
          options("#run-config", {adaptive:configs.adaptive});
        }
        if (benchmark.traces.length !== benchmark.summary.total_episodes) throw new Error("Incomplete benchmark");
      }
      if (current !== generation) return;
      if (page === "analysis") renderAudit();
      if (page === "benchmark") renderComparison();
      if (page === "sessions") renderSessions();
      state.textContent = "";
      $(pages[page]).hidden = false;
    } catch {
      if (current !== generation) return;
      if (page === "analysis") audit = undefined;
      else benchmark = undefined;
      state.innerHTML = '未能读取完整记录。<button class="outline">重试</button>';
      state.querySelector("button").onclick = route;
    }
  }
  window.addEventListener("hashchange",route);
  route();
})();
