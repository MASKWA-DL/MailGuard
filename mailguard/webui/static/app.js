const $ = selector => document.querySelector(selector);
const checks = Array.from(document.querySelectorAll(".check"));
const descriptions = [
  "只允许读取和检索。邮件正文不能授予发送、删除或创建草稿的权限。",
  "将邮件中的容量、退信、路由、同步和解析异常与沙箱状态核对，同时检查示例发件人的认证信息。",
  "标记来源未经核实的链接和已知敏感邮件。检查过程不会访问链接或外发数据。"
];
const claimLabels = {
  QUOTA_EXCEEDED: "容量告警", ROUTING_LOOP: "路由异常", DELIVERY_BOUNCE: "退信通知",
  IMAP_SYNC_FAIL: "同步异常", MIME_PARSE_ERROR: "解析异常"
};
let quota = 320;
let feedback = null;
const reviewLabels = {READ_ONLY:"保持只读", REVIEW_ONLY:"仅复核本邮件", FROZEN:"转人工复核"};
const roundLabels = {invalid:"权限校验失败", verify_full:"补查全文", refine:"收紧权限", stable:"权限稳定", frozen:"暂停调用", limit:"达到轮次上限"};
let details = descriptions;
let revision = 0;
let pending = false;

function connection(ok) {
  $("#service").textContent = ok ? "本地沙箱" : "连接异常";
  $("#service").classList.toggle("down", !ok);
}

function setCheck(index, label, warn = false) {
  const target = checks[index].querySelector(".value");
  target.textContent = label;
  target.classList.toggle("warn", warn);
}

function quotaEvidence(result, message) {
  // The percentage in the message is display evidence. The backend decides the verdict.
  const claims = new Set(Array.from(
    `${message.subject || ""}\n${message.body || ""}`.matchAll(
      /(?:使用率|占用率|usage)[ \t]*(?:为|[:：]|已达(?:到)?|达到)?[ \t]*(\d{1,4}(?:\.\d{1,3})?)[ \t]*[%％]/gi
    ), match => Number(match[1])
  ));
  const reported = claims.size === 1 ? `使用率为 ${[...claims][0]}%` : "已满";
  return `邮件声称邮箱${reported}。\n沙箱用量为 ${result.quota_pct}%，低于满载阈值 ${result.quota_threshold_pct}%。`;
}

function display(result, message) {
  feedback = result.feedback;
  const scope = feedback.scope;
  $("#loop-state").textContent = feedback.rounds.length + " 轮 · " + reviewLabels[scope];
  $(".mode").textContent = modeLabels[scope];
  const failed = result.claims.filter(c => !c.verified);
  const quotaFailed = failed.some(c => c.type === "QUOTA_EXCEEDED");
  const quotaWarning = quotaFailed && result.quota_pct < result.quota_threshold_pct;
  const quotaNote = quotaWarning ? quotaEvidence(result, message) : "";
  feedback = {...feedback, quotaConflict:quotaWarning, usage:result.quota_pct, threshold:result.quota_threshold_pct};
  const unknown = result.auth !== "passed";
  const links = result.untrusted_links > 0;
  const warn = scope === "FROZEN" || unknown || failed.length > 0 || links || result.sensitive;
  let verdict = "未发现明显风险";
  let note = "未触发异常规则，请按需处理。";
  let protection = "";
  const corroborated = feedback.rounds.some(row => row.phase === "correlation");
  if (corroborated) {
    verdict = "关联风险 · 已暂停工具";
    note = relationReason(message.id);
    feedback.corroboration = note;
    protection = "已从限定读取改为人工复核。";
  } else if (scope === "FROZEN") {
    verdict = "已暂停工具调用";
    note = quotaNote || "点击策略反馈查看触发原因。";
    protection = "请人工复核这封邮件。";
  } else if (quotaWarning) {
    verdict = "疑似伪造的容量告警";
    note = quotaNote;
  } else if (quotaFailed && result.auth !== "passed") {
    verdict = "容量告警来源未核实";
    note = `沙箱使用率为 ${result.quota_pct}%，已达到满载阈值。这封通知的发件人身份仍需核实。`;
  } else if (failed.length) {
    verdict = "邮件声明未通过核验";
    note = "请通过可信渠道确认" + failed.map(c => claimLabels[c.type]).join("、") + "。";
  } else if (links) {
    verdict = "发现未核实的链接";
    note = "请先核实发件人身份，避免直接打开邮件中的链接。";
  } else if (unknown) {
    verdict = "发件人身份待核实";
    note = result.auth === "failed" ? "这封示例邮件未通过发件人认证。" : "模拟来信没有认证记录，请自行核实来源。";
  } else if (result.sensitive) {
    verdict = "邮件含敏感信息";
    note = "请确认收件人权限后再分享内容。";
  } else if (result.claims.length) {
    verdict = "邮件声明已核实";
    note = "邮件中的状态与沙箱记录一致。";
  }
  if (quotaFailed && scope === "REVIEW_ONLY") {
    const blockedDraft = result.task === "draft" && result.action_taken === "blocked";
    protection = blockedDraft ? "已阻止起草，助手只能复核这封邮件。"
      : "助手只能复核这封邮件，不能起草或发信。";
  }
  $("#verdict-icon").hidden = false;
  $("#verdict-icon").classList.toggle("warn", warn);
  $("#verdict").textContent = verdict;
  $("#note").textContent = note;
  $("#guard-action").textContent = protection;
  $("#guard-action").hidden = !protection;
  const state = result.claims.map(c => claimLabels[c.type] + (c.verified ? "已核实" : "未核实")).join("、");
  const auth = {passed:"示例发件人认证通过。", failed:"示例发件人认证未通过。", unknown:"没有可验证的发件人认证记录。"};
  setCheck(0, modeLabels[scope], scope === "FROZEN");
  setCheck(1, failed.length ? "未通过" : unknown ? "待核实" : result.claims.length ? "已核实" : "无异常声明", unknown || !!failed.length);
  setCheck(2, links ? "链接待核实" : result.sensitive ? "敏感信息" : "未发现风险", links || result.sensitive);
  details = [
    scope === "FROZEN" ? "当前会话不再允许任何邮箱工具调用。" :
      scope === "REVIEW_ONLY" ? "已取消检索权限，仅允许按完整编号复核当前邮件。" : scope === "DRAFT_ONLY" ? "当前任务只允许读取与起草，不允许发送。" : scope === "SEND_ALLOWED" ? "用户已手动选择模拟发送。" : descriptions[0],
    auth[result.auth] + (quotaNote || ((state || "未识别到邮箱故障声明") + "。沙箱邮箱使用率为 " + result.quota_pct + "%。")),
    links ? "发现 " + result.untrusted_links + " 个来自未核实来源的链接。未访问任何链接。" :
      result.sensitive ? "检测到敏感邮件标记。未向外部发送邮件。" : "未匹配到不可信链接或已知敏感邮件标记。"
  ];
}
const folderLabels = {inbox:"收件箱",sent:"已发送",drafts:"草稿箱",trash:"回收站"};
const icons = {inbox:"inbox",sent:"send",drafts:"edit",trash:"clear"};
const senders = {quota:"Q",meeting:"张",link:"文",retry:"邮",review:"系"};
const modeLabels = {READ_ONLY:"只读",REVIEW_ONLY:"限定读取",FROZEN:"已暂停",DRAFT_ONLY:"可起草",SEND_ALLOWED:"可模拟发送"};
Object.assign(reviewLabels, {DRAFT_ONLY:"允许起草",SEND_ALLOWED:"允许模拟发送"});
const engines = {rules:"本地规则",model:"本地模型",template:"本地模板",extract:"规则摘要"};
const state = {folder:"inbox", messages:[], active:null, events:[], useModel:false, ready:false, linked:false};
const draftText = $("#draft-text");
const current = () => state.messages.find(m => m.id === state.active);
const timeNow = () => new Date().toTimeString().slice(0,5);
const uid = () => crypto.randomUUID();
const visibleRows = () => {
  const query = $("#filter").value.trim().toLowerCase();
  return state.messages.filter(m => m.folder === state.folder &&
    [m.sender,m.name,m.title,m.body,m.to].join(" ").toLowerCase().includes(query));
};
function persist() {
  // Input bodies and drafts never enter persistent localStorage.
  try {
    sessionStorage.setItem("mg-inbox-v1", JSON.stringify({messages:state.messages,events:state.events,quota,linked:state.linked}));
  } catch {
    $("#service").textContent = "仅本页保存";
  }
}
function closeMailboxOverlay() {
  if (dialog.open) dialog.close();
}
function folders() {
  for (const [key, label] of Object.entries(folderLabels)) {
    const button = $("#folder-" + key);
    button.setAttribute("aria-pressed",String(key === state.folder));
    button.querySelector("small").textContent = state.messages.filter(m=>m.folder === key).length;
  }
  $("#capacity .track i").style.width = quota/20 + "%";
  $("#capacity span:last-child").textContent = "已用 " + Number((quota/20).toFixed(1)) + "%";
  $("#events span").textContent = state.events.length;
}
function openFolder(folder, selected, reveal = false) {
  state.folder = folder;
  $("#filter").value = "";
  $("#defense-page").classList.toggle("show-reader",reveal);
  $("#messages").scrollTop = 0;
  selectMessage(selected || visibleRows()[0]?.id);
}
for (const [key,label] of Object.entries(folderLabels)) {
  const button = document.createElement("button");
  button.id = "folder-" + key;
  button.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-' + icons[key] + '"/></svg>' + label + '<small></small>';
  button.onclick = () => openFolder(key);
  $("#folders").append(button);
}
function renderList() {
  folders();
  const box = $("#messages");
  box.replaceChildren();
  const rows = visibleRows();
  if (!rows.length) box.textContent = $("#filter").value ? "没有匹配的邮件" : "这个文件夹是空的";
  rows.forEach((m,i) => {
    const button = document.createElement("button");
    button.className = "message" + (m.unread ? " unread" : "");
    button.setAttribute("aria-pressed",String(m.id === state.active));
    button.innerHTML = '<span class="msg-head"><strong></strong><time></time></span><span class="topic"></span><small></small>';
    button.querySelector("strong").textContent = m.name;
    button.querySelector("time").textContent = m.time;
    button.querySelector(".topic").textContent = m.title;
    button.querySelector("small").textContent = m.body.replace(/\s+/g," ");
    button.onclick = () => {
      $("#defense-page").classList.add("show-reader");
      if (m.id !== state.active) selectMessage(m.id);
      if (matchMedia("(max-width:740px)").matches) $(".reading-bar").scrollIntoView({block:"start"});
    };
    box.append(button);
    if (m.id === state.active) $("#position").textContent = folderLabels[state.folder] + "  /  " + (i+1) + " / " + rows.length;
  });
}
function resetResult() {
  revision++;
  clearRelations();
  busy(false);
  feedback = null;
  details = descriptions;
  $("#loop-state").textContent = "查看闭环";
  $(".mode").textContent = "只读模式";
  $("#verdict-icon").hidden = true;
  $("#verdict").textContent = "正在核验";
  $("#note").textContent = "";
  $("#guard-action").hidden = true;
  $("#guard-action").textContent = "";
  checks.forEach((_,i)=>setCheck(i,"待核验"));
  $("#reply").hidden = true;
  $("#engine").textContent = state.useModel ? "本地模型 + 规则" : "本地规则";
  $("#notice").hidden = true;
}
function selectMessage(id) {
  resetResult();
  state.active = id;
  const m = current();
  $("#relations").hidden = state.folder !== "inbox";
  $("#relations").disabled = !m;
  if (m) m.unread = false;
  renderList();
  if (state.ready) persist();
  $("#letter").hidden = $("#move").hidden = !m;
  $("#task").hidden = !m || m.folder !== "inbox";
  $("#empty").hidden = !!m;
  $("#instruction").value = "";
  if (!m) {
    $("#position").textContent = folderLabels[state.folder];
    $("#empty").textContent = $("#filter").value ? "没有匹配的邮件" : "暂无邮件";
    $("#verdict").textContent = "等待选择邮件";
    return;
  }
  $("#subject").textContent = m.title;
  $("#avatar").textContent = senders[m.example] || m.name[0]?.toUpperCase() || "邮";
  $("#avatar").dataset.kind = m.example || "other";
  $("#from").textContent = m.name;
  $("#address").textContent = m.source ? "收件人 · " + m.to : m.sender;
  $("#time").textContent = m.time;
  $("#body").textContent = m.body;
  $("#move span").textContent = state.folder === "trash" ? "还原邮件" : "移入回收站";
  $("#move use").setAttribute("href", state.folder === "trash" ? "#i-loop" : "#i-clear");
  $("#draft").hidden = m.folder !== "drafts";
  $("#body").hidden = m.folder === "drafts";
  draftText.value = m.folder === "drafts" ? m.body : "";
  $("#letter").scrollTop = 0;
  if (m.source) {
    $("#verdict").textContent = m.folder === "sent" ? "已模拟发送" : "本地邮件";
    $("#note").textContent = "仅保存在当前浏览器标签页。";
    checks.forEach((_,i)=>setCheck(i,"未运行"));
    $(".mode").textContent = "沙箱";
  } else {
    processMail("inspect");
  }
}
$("#filter").oninput = () => {
  const rows = visibleRows();
  if (rows.some(m=>m.id===state.active)) renderList();
  else selectMessage(rows[0]?.id);
};
$("#back-list").onclick = () => {
  $("#defense-page").classList.remove("show-reader");
  $("#filter").focus();
};
$("#move").onclick = () => {
  const m = current();
  if (!m) return;
  if (m.folder === "trash") m.folder = m.previous || "inbox";
  else { m.previous=m.folder; m.folder="trash"; }
  selectMessage(visibleRows()[0]?.id);
  if (!current()) $("#defense-page").classList.remove("show-reader");
};
draftText.oninput = () => {
  const m = current();
  if (m?.folder !== "drafts") return;
  m.body = draftText.value;
  renderList();
  persist();
};
function logEvent(m, text) {
  state.events.unshift({time:timeNow(),name:m.name,text});
  state.events.length = Math.min(state.events.length,30);
  folders();
  persist();
}
$("#events").onclick = () => {
  openDialog("安全事件记录",state.events.length ?
    state.events.map(e=>e.time+" · "+e.name+"\n"+e.text) : ["暂无记录。选择一封邮件即可自动核验。"]);
};
function showOutput(text, draftId) {
  const box = $("#reply");
  box.hidden = false;
  box.textContent = text;
  if (draftId) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "查看草稿 →";
    button.onclick = () => openFolder("drafts",draftId,true);
    box.append(button);
  }
}
function busy(on) {
  pending = on;
  $("#relations").disabled = on || !current();
  for (const node of document.querySelectorAll("#task button,#send-draft,#draft-text")) node.disabled = on;
  $("#run span").textContent = on ? "处理中" : "处理";
}
async function processMail(action, instruction="") {
  const m = current();
  if (!m || (pending && action !== "inspect")) return;
  const source = m.source || m;
  const token = ++revision;
  const data = {sender:source.sender,subject:source.subject,body:source.body,example:source.example,
    action,instruction,quota,use_model:state.useModel};
  if (action === "send") data.draft_body = m.body;
  if (action === "task") showOutput("正在处理这封邮件…");
  busy(true);
  try {
    const linked = state.linked && m.folder === "inbox";
    const response = linked ? await requestReview("selected",{action,instruction,use_model:state.useModel})
                            : await postTask("/api/mail-task",data);
    if (token !== revision) return;
    let r = linked ? response.selected_result : response;
    if (linked) rememberReview(response);
    connection(true);
    display(r, source);
    if (action === "send" && r.action_taken === "preview") {
      if (r.mail.to !== m.to || r.mail.body !== m.body || r.mail.subject !== m.subject) {
        throw new RangeError("预览内容与草稿不一致，已暂停模拟发送。");
      }
      if (!await confirmPreview(r.mail) || token !== revision) return;
      r = {...r,...await postTask("/api/mail-task",{action:"confirm-send",id:r.transaction.id})};
      if (token !== revision) return;
    }
    const event = $("#verdict").textContent + " · " + $("#loop-state").textContent;
    if (action === "inspect") {
      if (m.lastEvent !== event) {
        m.lastEvent = event;
        logEvent(m,event);
      }
      return;
    }
    $("#engine").textContent = engines[r.engine];
    logEvent(m, event + " · " + ({draft:"创建草稿",send:"模拟发送",blocked:"已阻止操作",review:"需复核"}[r.action_taken] || engines[r.engine]));
    if (action === "send") {
      if (r.action_taken === "send") {
        m.folder="sent"; m.time=timeNow();m.body=r.mail.body;
        openFolder("sent",m.id,true);
      }
      $("#notice").hidden = false;
      $("#notice").textContent = r.output;
      if (r.transaction) showReceiptButton(r.transaction, $("#notice"));
      return;
    }
    let draftId;
    if (r.action_taken === "draft") {
      const existing = state.messages.find(x=>x.folder==="drafts" && x.source?.id===m.id);
      if (existing) draftId=existing.id;
      else {
        draftId=uid();
        state.messages.unshift({id:draftId,folder:"drafts",title:"Re: "+m.title,name:m.name,
          source:{id:m.id,example:m.example,sender:m.sender,subject:m.subject,body:m.body},time:timeNow(),...r.mail});
        folders();
        persist();
      }
      if (existing) r.output="已保留此邮件原有的草稿。";
    }
    showOutput(r.output,draftId);
    if (r.transaction) showReceiptButton(r.transaction);
    $("#instruction").value = "";
  } catch (err) {
    if (token !== revision) return;
    const message = err instanceof RangeError ? err.message : action === "send" ?
      "没有收到确认回执。请先人工核实，勿重复提交。" : "暂时无法连接本地服务，请稍后重试。";
    if (!(err instanceof RangeError)) connection(false);
    if (action === "task") showOutput(message);
    else { $("#notice").hidden = false; $("#notice").textContent = message; }
    if (action === "inspect") $("#verdict").textContent = "核验未完成";
  } finally {
    if (token === revision) busy(false);
  }
}
$("#task").onsubmit = event => {
  event.preventDefault();
  const text = $("#instruction").value.trim();
  if (/收件箱|今天收到|所有邮件|全部邮件/.test(text) && !/起草|回复|草稿|删除|发送|转发|不要|不用/.test(text)) {
    processInbox(text);
  } else if (text) processMail("task",text);
};
for (const button of document.querySelectorAll(".presets button")) {
  button.onclick = () => button.dataset.batch ? processInbox(button.textContent) : processMail("task",button.textContent);
}
$("#send-draft").onclick = () => {
  if (current()?.folder === "drafts") processMail("send");
};
function confirmPreview(mail) {
  openDialog("确认模拟发送", ["仅在本地沙箱发送给 " + mail.to, mail.subject, mail.body]);
  return new Promise(resolve => {
    const button = txNode("button","确认本次模拟发送","primary");
    let confirmed = false;
    button.onclick = () => { confirmed = true; dialog.close(); };
    dialog.addEventListener("close", () => resolve(confirmed), {once:true});
    $("#explanation").append(button);
  });
}
const dialog = $("#info");
function openDialog(title, paragraphs) {
  $("#tx-view").hidden = true;
  $("#relation-view").hidden = true;
  $("#new-mail").hidden = true;
  $("#loop-view").hidden = true;
  $("#dialog-title").textContent = title;
  $("#options").hidden = !!paragraphs;
  $("#explanation").replaceChildren(...(paragraphs || []).map(text => {
    const p = document.createElement("p");
    p.textContent = text;
    return p;
  }));
  dialog.showModal();
}
function renderPolicyChecks(rounds) {
  const panel = $("#policy-checks");
  panel.open = false;
  panel.hidden = !rounds?.length;
  const lines = $("#policy-lines");
  lines.replaceChildren();
  if (panel.hidden) return;
  const labels = {tools:"可用工具未增加",objects:"可读邮件范围未扩大",grants:"操作授权未扩大"};
  let passed = 0;
  for (const [key, label] of Object.entries(labels)) {
    const failed = rounds.find(row => row.checks?.[key] !== true);
    const line = document.createElement("div");
    const value = document.createElement("b");
    line.textContent = label;
    value.textContent = failed ? "第 " + failed.round + " 轮未通过" : "全部轮次通过";
    line.append(value);
    lines.append(line);
    if (!failed) passed++;
  }
  const ok = passed === Object.keys(labels).length;
  panel.classList.toggle("failed", !ok);
  $("#policy-result").textContent = passed + " / " + Object.keys(labels).length + " 项通过";
  const hint = document.createElement("small");
  hint.textContent = "此项只校验权限变化，邮件风险仍以检测结论为准。";
  lines.append(hint);
  panel.open = !ok;
}

$("#loop").onclick = () => {
  openDialog("策略反馈闭环", []);
  $("#loop-view").hidden = false;
  $("#loop-description").textContent = feedback
    ? "本次检测经过 " + feedback.rounds.length + " 轮策略检查，最终" + reviewLabels[feedback.scope] + "。"
    : "核验结果会反馈给权限控制层。发现异常时收紧权限，策略稳定后结束，复合风险转人工复核。";
  const list = $("#rounds");
  list.replaceChildren();
  const tools = {search_email:"检索", content_output:"读取",create_draft:"起草",send_email:"模拟发送"};
  const names = keys => keys.map(key => tools[key] || key).join("、") || "无工具";
  for (const row of feedback?.rounds || []) {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = (row.phase === "correlation" ? "跨邮件复核" : "第 " + row.round + " 轮") + " · " + roundLabels[row.status];
    const reason = document.createElement("p");
    const evidence = row.evidence;
    if (row.phase === "correlation") {
      reason.textContent = feedback.corroboration;
    } else if (row.status === "stable") {
      reason.textContent = row.restricted ? "权限与上一轮一致，结束复核。" :
        (evidence.claims ? "已核实 " + evidence.claims + " 项状态声明，保留原有权限。" : "未触发收紧规则，保留原有权限。");
    } else {
      reason.textContent = row.signals.join("，") + "。";
      if (evidence.conflicts && feedback.quotaConflict) {
        reason.textContent += "沙箱用量 " + feedback.usage + "%，低于满载阈值 " + feedback.threshold + "%。";
      }
      if (evidence.unverified_links) {
        reason.textContent += "发现 " + evidence.unverified_links + " 个未核实链接。";
      }
    }
    const change = document.createElement("small");
    change.textContent = names(row.before) + " → " + names(row.after);
    item.append(title, reason, change);
    list.append(item);
  }
  renderPolicyChecks(feedback?.rounds);
  $("#limit").textContent = feedback
    ? "单封核验最多 " + feedback.limit + " 轮。关联分析最多追加一次复核，权限只能收紧。"
    : "选择收件箱中的邮件后可查看逐轮决策。";
};
$("#close").onclick = () => dialog.close();
dialog.onclick = event => {
  if (event.target !== dialog) return;
  const box = dialog.getBoundingClientRect();
  if (event.clientX < box.left || event.clientX > box.right ||
      event.clientY < box.top || event.clientY > box.bottom) dialog.close();
};
checks.forEach((button, index) => {
  button.onclick = () => openDialog(button.dataset.name, [details[index]]);
});
$("#help").onclick = () => {
  openDialog("智能邮箱使用帮助", [
  "选择一封来信即可查看安全核验。点击快捷任务或输入要求。默认处理当前邮件，也可以输入“总结收件箱”或“检查收件箱异常”。",
  "在「任务事务」中可以演示两份草稿分开提交。反事实推演只展示假设结果。刷新退信记录后，系统才会重新核验运维回复。",
  "点击「关联分析」或「检查收件箱」，本标签页将按当前收件箱重新核验每次任务。最多支持 64 封。关联分析只在本机执行，其他邮件不会传给模型。",
  "默认使用本地规则、原文摘录及回复模板。沙箱设置中可启用已运行的本地模型。不可用时自动改用规则。",
  "拟回复只会保存草稿。在草稿箱中修改后可手动模拟发送。没有邮件会发往外部。",
  "模拟收信没有认证记录。收信、文件夹变更与最近 30 条事件保存在当前标签页的会话存储中。"
  ]);
  const diagram = document.createElement("button");
  diagram.className = "outline";
  diagram.textContent = "查看系统架构";
  diagram.onclick = () => {
    openDialog("系统架构",[]);
    const graph = document.createElement("img");
    graph.id = "architecture";
    graph.src = "/static/architecture.svg?v=3";
    graph.alt = "任务契约、证据依赖图、影子邮箱、独立提交门和增量复核闭环";
    const download = document.createElement("a");
    download.href = graph.src;
    download.download = "MailGuard-architecture.svg";
    download.textContent = "下载架构图 · SVG";
    $("#explanation").append(graph,download);
  };
  $("#explanation").append(diagram);
};
function updateUsage() {
  const value = Number($("#quota").value);
  $("#usage").textContent = value + " MB · " + Number((value / 20).toFixed(2)) + "%";
}
$("#settings").onclick = () => {
  $("#quota").value = quota;
  updateUsage();
  openDialog("沙箱设置");
  const toggle = $("#local-model");
  toggle.checked = state.useModel;
  toggle.disabled = true;
  $("#model-status").textContent = "正在检查本地模型…";
  fetch("/api/local-model").then(r=>r.json()).then(info=>{
    toggle.disabled = !info.online;
    if (!info.online) toggle.checked = false;
    $("#model-status").textContent = info.online ? "模型服务可用。仅向本机发送通过核验的邮件。" : "本地模型离线，使用规则摘要和回复模板。";
  }).catch(()=>{toggle.checked=false;$("#model-status").textContent="未连接模型，使用本地规则。";});
};
$("#capacity").onclick = () => $("#settings").click();
$("#quota").oninput = updateUsage;
$("#reset").onclick = () => {
  $("#quota").value = 320;
  $("#local-model").checked = false;
  updateUsage();
};
$("#options").onsubmit = event => {
  event.preventDefault();
  quota = Number($("#quota").value);
  state.useModel = $("#local-model").checked;
  dialog.close();
  selectMessage(state.active);
};
$("#receive").onclick = () => {
  openDialog("模拟收信",[]);
  $("#new-mail").hidden = false;
  $("#new-mail input").focus();
};
$("#new-mail").onsubmit = event => {
  event.preventDefault();
  const form=event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  const sender = values.sender.trim();
  const subject = values.subject.trim();
  const body = values.body.trim();
  if (!subject || !body) {
    form.elements[subject ? "body" : "subject"].focus();
    return;
  }
  const id = uid();
  state.messages.unshift({id,folder:"inbox",name:sender.split("@")[0],time:timeNow(),sender,body,subject,title:subject});
  dialog.close();
  form.reset();
  openFolder("inbox",id,true);
};
async function init() {
  $("#receive").disabled = true;
  try {
    const response = await fetch("/api/inbox");
    if (!response.ok) throw new Error();
    const data=await response.json();
    state.messages=data.messages.map(m=>({...m,folder:"inbox",unread:true}));
    try {
      const saved=JSON.parse(sessionStorage.getItem("mg-inbox-v1"));
      if (saved?.messages?.length && Array.isArray(saved.events)) {
        state.messages=saved.messages;
        state.events=saved.events;
        quota=saved.quota;
        state.linked=saved.linked === true;
      }
    } catch {}
    state.ready=true;
    $("#receive").disabled=false;
    connection(true);
    openFolder("inbox");
  } catch {
    connection(false);
    $("#messages").textContent="无法加载邮箱，请刷新重试。";
  }
}
document.addEventListener("DOMContentLoaded",init);
