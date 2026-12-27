// One server snapshot per task. Positions always refer to unfiltered inbox order.
let lastReview = null;
const inboxRows = () => state.messages.filter(m => m.folder === "inbox");

async function postTask(path, data) {
  const res = await fetch(path, {method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify(data),signal:AbortSignal.timeout(35000)});
  const result = await res.json();
  if (res.status === 400) throw new RangeError(result.detail);
  if (!res.ok) throw new Error();
  return result;
}

async function requestReview(mode, task={}) {
  const rows = inboxRows();
  const response = await postTask("/api/inbox-review", {
    mode,quota,selected:rows.findIndex(m=>m.id===state.active),...task,
    messages:rows.map(({sender,subject,body,example})=>({sender,subject,body,example}))
  });
  return {...response, messages:rows.map(({id,title,name})=>({id,title,name}))};
}

function clearRelations() {
  lastReview = null;
  $("#relations span").hidden = true;
  $("#relations").classList.remove("active");
}

function rememberReview(result) {
  lastReview = result;
  state.linked = true;
  const total = result.edges.length;
  $("#relations").classList.add("active");
  $("#relations span").textContent = total + " 对";
  $("#relations span").hidden = false;
}

const tightened = row => row.single !== row.final;
const needsReview = row => !row.authenticated || row.sensitive || ["REVIEW_ONLY","FROZEN"].includes(row.final);

function relationReason(id) {
  const i = lastReview.messages.findIndex(m=>m.id===id);
  const edge = lastReview.edges.find(e=>e.corroborates && (e.a===i || e.b===i));
  if (!edge) return "关联来信中同时发现未通过核验的状态声明和链接风险。";
  const other = lastReview.messages[edge.a===i ? edge.b : edge.a];
  const name = other.name.length > 16 ? other.name.slice(0,16) + "…" : other.name;
  const shared = edge.via.includes("url") ? "同一链接" : "相同的发件地址";
  const evidence = lastReview.rows[i].conflict ? "含有未核实的链接" : "有未通过核验的状态声明";
  return "这封邮件与「" + name + "」的来信使用" + shared + "，后者" + evidence + "。";
}

async function processInbox(instruction, showGraph=false) {
  if (pending || current()?.folder !== "inbox") return;
  const token = ++revision;
  const summary = /总结|摘要|概括|重点|要点/.test(instruction);
  busy(true);
  showOutput("正在核验收件箱并比对关联证据…");
  try {
    const report = await requestReview(summary ? "summary" : "check");
    if (token !== revision) return;
    rememberReview(report);
    const {rows,edges,messages,selected_result} = report;
    display(selected_result,current());
    const recap = "收件箱共 " + rows.length + " 封，" + rows.filter(needsReview).length +
      " 封需留意。发现 " + edges.length + " 对关联，" + rows.filter(tightened).length + " 封收紧权限。";
    const lines = rows.map((row,i)=>messages[i].name + " · " + row.output);
    showOutput(showGraph ? recap : [recap,...lines].join("\n\n"));
    if (!showGraph) $("#instruction").value = "";
    $("#engine").textContent = "本地关联分析";
    logEvent({name:"收件箱"},recap);
    connection(true);
    if (showGraph && !$("#defense-page").hidden && !dialog.open) showRelations();
  } catch (e) {
    if (token === revision) showOutput(e instanceof RangeError ? e.message : "关联分析未完成，请重试。");
  } finally {
    if (token === revision) busy(false);
  }
}

function relationElement(tag, label, style) {
  const el = document.createElement(tag);
  if (style) el.className = style;
  el.textContent = label;
  return el;
}

function showRelations() {
  if (!lastReview) return;
  const {rows,edges,messages} = lastReview;
  openDialog("跨邮件关联分析",[]);
  $("#relation-view").hidden = false;
  const counts = $("#relation-counts");
  const pairs = $("#relation-pairs");
  const table = $("#relation-rows");
  counts.replaceChildren();
  pairs.replaceChildren();
  table.replaceChildren();
  for (const [label,value] of [["核验邮件",rows.length],["直接关联",edges.length],
                               ["收紧权限",rows.filter(tightened).length]]) {
    const cell = relationElement("div",label);
    cell.prepend(relationElement("b",value));
    counts.append(cell);
  }

  const jump = i => {
    dialog.close();
    openFolder("inbox", messages[i].id, true);
    if (matchMedia("(max-width:940px)").matches) $(".protection").scrollIntoView({block:"start"});
  };
  const evidence = row => [row.conflict && "状态冲突",row.links && "链接未核实"].filter(Boolean).join(" · ");
  const node = i => {
    const btn = relationElement("button", "", "relation-node");
    btn.title = messages[i].title;
    btn.append(relationElement("strong",messages[i].name),relationElement("small",evidence(rows[i])));
    btn.onclick = () => jump(i);
    return btn;
  };
  const ordered = [...edges].sort((x,y)=>Number(y.corroborates)-Number(x.corroborates));
  configureReplay(lastReview, ordered);
  if (!ordered.length) pairs.append(relationElement("p","未发现直接关联，保留各邮件的单封核验结果。"));
  // Long graphs are paged so every relationship remains inspectable.
  let offset = 0;
  function more() {
    const page = ordered.slice(offset,offset + 6);
    for (const edge of page) {
      const pair = relationElement("div","","relation-pair");
      const via = edge.via.map(k=>k==="url" ? "相同链接" : "相同地址").join(" + ");
      pair.append(node(edge.a),relationElement("span",via,"relation-line"),node(edge.b));
      pair.append(relationElement("small",edge.corroborates ?
        "两封邮件的风险证据互相印证，相关工具已暂停。" : "仅有共同来源，未追加限制。"));
      pairs.append(pair);
    }
    offset += page.length;
    if (offset < ordered.length) {
      const next = relationElement("button","继续查看关联 ↓","load-pairs");
      next.onclick = () => {next.remove(); more();};
      pairs.append(next);
    }
  }
  more();
  rows.forEach((row,i)=>{
    const button = relationElement("button","","policy-row");
    button.title = messages[i].title;
    button.classList.toggle("tightened",tightened(row));
    button.append(relationElement("span",messages[i].name),relationElement("span",modeLabels[row.single]),
                  relationElement("b",modeLabels[row.final]));
    button.onclick = () => jump(i);
    table.append(button);
  });
  dialog.scrollTop = 0;
}

$("#relations").onclick = () => lastReview ? showRelations() : processInbox("检查收件箱",true);

function configureReplay(snapshot, edges) {
  const select = $("#exclude-mail");
  const button = $("#replay-go");
  const output = $("#replay-result");
  $("#replay").hidden = !edges.length;
  select.replaceChildren();
  // Prefer a source whose removal might explain an observed restriction.
  const targets = [...new Set(edges.flatMap(e => [e.a,e.b]))];
  targets.sort((a,b)=>Number(tightened(snapshot.rows[a])) - Number(tightened(snapshot.rows[b])));
  for (const i of targets) {
    const m = snapshot.messages[i];
    select.add(new Option(m.name + " · " + m.title,i));
  }
  select.onchange = () => {output.textContent = "独立重算两次，只比较其余邮件的权限。";};
  select.onchange();
  button.disabled = select.disabled = false;
  button.onclick = async () => {
    const run = button.onclick;
    button.disabled = select.disabled = true;
    output.textContent = "正在独立重算…";
    try {
      const result = await requestReview("replay",{exclude:Number(select.value)});
      if (lastReview !== snapshot || run !== button.onclick) return;
      const changes = result.changes.map(c=>snapshot.messages[c.index].name + " · " +
        modeLabels[c.before] + " → " + modeLabels[c.after]);
      output.textContent = "关联 " + result.before_edges + " → " + result.after_edges + " 对，" +
        result.compared + " 封中 " + changes.length + " 封权限变化。当前权限未修改。";
      for (const line of changes) output.append(relationElement("strong",line));
    } catch {
      if (run === button.onclick) output.textContent = "对照推演未完成，请重试。";
    } finally {
      if (run === button.onclick) button.disabled = select.disabled = false;
    }
  };
}
