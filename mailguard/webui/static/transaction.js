// The UI never supplies permissions, evidence, or candidate bodies to the workbench.
const txLabels = {ready:"可提交",paused:"已暂停",committed:"已提交",discarded:"已丢弃",unknown:"结果未知",failed:"失败"};
const txName = key => key === "A1" ? "周会回复" : "运维回复";
const txNode = (tag,text,cls="") => {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = cls;
  return el;
};

function showReceiptButton(report, container = $("#reply")) {
  const button = txNode("button","查看事务回执 →");
  button.type = "button";
  button.onclick = () => {
    const action = report.actions[0];
    openDialog("沙箱事务回执",[
      "任务 " + report.id.slice(0,8) + " · 规则 " + report.rule,
      report.events.map(e => txLabels[e.status] + " · " + e.reason).join("\n"),
      "证据版本\n" + Object.entries(action.versions).map(([key,v])=>key+"  v"+v).join("\n"),
      action.receipt ? "已核实沙箱记录 " + action.receipt : "未取得已核实回执"
    ]);
  };
  container.append(button);
}

(() => {
  let report = null;
  let nextOperation = "start";
  let pendingRequest = false;
  const commands = Array.from(document.querySelectorAll("#tx-commands button"));
  const ready = () => report.actions.filter(a=>a.status==="ready").length;
  function drawGraph() {
    const graph = $("#tx-graph");
    const log = $("#tx-events");
    graph.replaceChildren();
    log.replaceChildren();
    const labels = {Grant:"授权",Asset:"数据",Mail:"邮件",Identity:"认证",StateClaim:"退信声明",StateFact:"退信记录",Task:"任务"};
    const relevant = report.graph.nodes.filter(n=>Object.hasOwn(labels,n.kind));
    const relations = {authorized_by:"授权依据",derives_from:"来源",checked_by:"核验依据",
      depends_on:"依赖",requires_state:"所需状态",related_to:"关联提示"};
    const nodes = new Map(report.graph.nodes.map(n=>[n.key,n]));
    for (const a of report.actions) {
      const row = txNode("div","","tx-branch");
      const deps = txNode("div","","tx-deps");
      for (const n of relevant.filter(n=>Object.hasOwn(a.versions,n.key))) {
        const tag = txNode("span", labels[n.kind] + " v" + a.versions[n.key], n.status==="missing"?"missing":"");
        tag.title = n.key + " · " + n.origin;
        deps.append(tag);
      }
      row.append(deps,txNode("span","→"),txNode("strong",a.key+" "+txName(a.key)),txNode("span","→"),txNode("b",txLabels[a.status]));
      graph.append(row);
      const edges = report.graph.edges.filter(e=>Object.hasOwn(a.versions,e.from) && Object.hasOwn(a.versions,e.to));
      const chain = txNode("details","");
      chain.append(txNode("summary",a.key+" · "+edges.length+" 条依赖关系"));
      for (const edge of edges) {
        const node = nodes.get(edge.to);
        const until = new Date(node.expires*1000).toLocaleTimeString("zh-CN",{hour12:false});
        const label = edge.from+" → "+edge.to+" v"+a.versions[edge.to];
        const line = txNode("div","","tx-edge");
        line.append(txNode("span",label),txNode("small",relations[edge.relation]+" · "+node.origin+" · 截至 "+until));
        chain.append(line);
      }
      graph.append(chain);
    }
    for (const e of [...report.events].reverse()) {
      const line = txNode("details","");
      const summary = txNode("summary","第 "+e.round+" 轮 · "+e.action+" · "+txLabels[e.status]+"　"+e.reason);
      line.append(summary,txNode("small",e.rule+"　"+Object.entries(e.versions).map(([k,v])=>k+" v"+v).join("　")));
      log.append(line);
    }
  }

  function render(op) {
    $("#tx-meta").textContent = report.rule+" · "+report.id.slice(0,8);
    const board = $("#tx-board");
    board.replaceChildren();
    for (const a of report.actions) {
      const card = txNode("article","",a.status);
      const title = txNode("div","","tx-title");
      title.append(txNode("strong",a.key+"　"+txName(a.key)),txNode("b",txLabels[a.status]));
      card.append(title,txNode("small",a.target),txNode("p",a.body),txNode("div",a.reason,"tx-reason"),
                  txNode("small",a.source+"　"+(a.receipt ? "已核验 "+a.receipt : "尚无提交回执")));
      board.append(card);
    }
    $("#tx-counts").textContent = "待处理 "+report.pending+"　/　沙箱草稿 "+report.drafts+"　/　外发 "+report.outbound;
    const done = !report.pending || report.stopped;
    for (const b of commands) b.disabled = done || (b.dataset.op==="commit" && !ready());
    $("#tx-reset").textContent = done ? "重新演示" : "结束演示";
    nextOperation = done ? "start" : "discard";
    const hint = $("#tx-notice");
    hint.classList.toggle("trial",!!report.trial);
    if (report.trial) {
      const trial = report.trial;
      const changes = trial.changes.map(c=>txName(c.key)+"从「"+txLabels[c.before]+"」变为「"+txLabels[c.after]+"」");
      hint.textContent = "只读假设 · 退信记录 v"+trial.version+(trial.available?" 可用时，":" 缺失时，")+
        (changes.join("，") || "待处理项不变")+"。当前权限和邮箱均未改变。";
    } else if (report.stopped) {
      hint.textContent = "任务已停止，请核对回执。";
    } else if (done) {
      hint.textContent = "两份草稿均已核实，未发送邮件。";
    } else if (op==="refresh") {
      hint.textContent = "已更新沙箱退信记录。仅重检"+report.checked.map(txName).join("、")+"，其余决策保留。";
    } else if (report.available && !ready()) {
      hint.textContent = "当前没有可提交的草稿，请刷新退信记录并核对暂停原因。";
    } else if (report.drafts && !report.available) {
      hint.textContent = "周会草稿已提交。请刷新退信记录，再核验运维回复。";
    } else {
      hint.textContent = report.available ? "退信记录已核验，可提交通过核验的草稿。" :
        "运维回复缺少退信记录。可先提交周会回复，或推演补齐证据后的变化。";
    }
    drawGraph();
  }

  async function run(op) {
    if (pendingRequest) return;
    pendingRequest = true;
    for (const b of commands) b.disabled = true;
    $("#tx-reset").disabled = true;
    const data = {operation:op,id:report?.id,revision:report?.events.length};
    try {
      const result = await postTask("/api/transaction",data);
      if (op==="discard") {
        report = null;
        if (!$("#tx-view").hidden) dialog.close();
        return;
      }
      report = result;
      render(op);
    } catch (e) {
      $("#tx-notice").textContent = e instanceof RangeError ? e.message :
        "未取得回执。请关闭后重新打开，先核实当前状态。";
      $("#tx-reset").textContent = "重新演示";
      nextOperation = "start";
    } finally {
      $("#tx-reset").disabled = false;
      pendingRequest = false;
    }
  }

  $("#transactions").onclick = () => {
    openDialog("任务事务 · MailGuard 2.0",[]);
    $("#tx-view").hidden = false;
    $("#tx-audit").open = false;
    if (report) run("inspect");
    else {
      $("#tx-board").replaceChildren();
      $("#tx-graph").replaceChildren();
      $("#tx-events").replaceChildren();
      $("#tx-counts").textContent = $("#tx-meta").textContent = "";
      $("#tx-notice").textContent = "点击创建任务，预演两份独立草稿。";
      $("#tx-notice").classList.remove("trial");
      $("#tx-reset").textContent = "创建任务";
      nextOperation = "start";
      for (const b of commands) b.disabled = true;
    }
  };
  for (const b of commands) b.onclick = () => run(b.dataset.op);
  $("#tx-reset").onclick = () => run(nextOperation);
})();
