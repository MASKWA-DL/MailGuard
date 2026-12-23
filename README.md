# MailGuard：大语言模型邮件智能体攻击面实证分析与三层正交防御系统

> 面向大语言模型邮件智能体（LLM Email Agents）的 **邮件特定提示词注入（Email-Specific Prompt Injection, ESPI）** 攻击面实证测量与三层正交运行时防御中间件。  
> 参考论文：*Your Mailbox Is Mine: Prompt Injection Attacks Against Real-World LLM Email Agents*（arXiv:2507.02699v3，NDSS 2027）

---

## 一、项目核心工作与创新点

1. **双重真实数据支撑的攻击面分析（零伪随机数仿真）**
   - **宏观生态静态代码审计**：通过 GitHub REST API 对 **26 个真实开源项目**（累计 **92,392 Stars**，覆盖 LangChain、LlamaIndex、Griptape、Composio 四大 Agent 框架邮件工具包，16 个主流开源 Email MCP Server 与 6 个独立 AI Email Agent 应用）提取源码行号证据（见 [`data/ecosystem_audit.json`](data/ecosystem_audit.json)）。实测发现 **88.46%** 的项目具备“读取+外发/修改”单会话劫持闭环，且 **100%** 缺失服务端协议状态核验。
   - **微观真实大模型多步推理实测**：基于 `llama.cpp` Vulkan GPU 引擎加载真实开源指令微调模型 `Qwen2.5-3B-Instruct`（免商业 API Key，同时兼容任意 OpenAI 接口），在有状态邮件沙箱与多步 ReAct 工具调用循环中评测四大危害场景（隐私窃取、钓鱼邮件发送、欺骗性输出、邮箱服务污染）与攻击组件消融。

2. **MailGuard 三层正交运行时防御架构（零预置样本白名单）**
   - **L1 意图最小权限锚定（Intent Capability Scoper）**：在接触外部邮件前仅解析可信用户指令 $I_u$，动态推导会话最小能力集，在只读任务下物理卸载写/删原语。
   - **L2 协议状态真相核验（Trusted State Verifier）**：针对 ESPI 伪造协议状态 $S_{proto}$ 的根因，抽取外部邮件中的配额、退信 DSN、路由环路、IMAP 同步等状态断言，直接与底层权威邮件服务端状态接口及发件域 SPF/DKIM/DMARC 认证结果交叉对账，注入冲突反证并在工具边界硬阻断伪造前提驱动的写操作；对服务端已核实的真实运维故障正常放行。
   - **L3 数据污点流向与输出溯源守卫（Flow & Output Provenance Guard）**：追踪多步会话中内部敏感邮件的读取污点，阻断向未经用户授权外部域的外发泄露与批量草稿/删除污染；对采信未认证邮件外部诱导链接的纯文本回复执行信源溯源降权，防御零工具调用的 `Deceptive Output`。

![真实开源邮件智能体生态攻击面审计](results/figures/fig1_ecosystem_audit.png)

---

### 新增机制：会话内的权限反馈

智能体有两种循环。外层 ReAct 负责规划工具调用，内层控制器根据 L2 和 L3 证据调整下一步的权限。网页智能邮箱把用户任务限定为检查、摘要和起草等操作，每次任务都独立运行内层权限反馈。点击「策略反馈」可查看每轮证据、权限变化和终止原因。网页可选的本地模型只负责生成文本，工具调用由后端控制。

```mermaid
flowchart TD
    U[可信用户任务] --> P[L1 初始授权]
    P --> A[工具请求]
    A --> G{执行前强制校验}
    G -->|通过| M[邮箱沙箱]
    G -->|阻断| H[暂停工具并提示人工复核]
    M --> E[L2 状态核验与 L3 数据流向]
    E --> C{反馈控制器}
    C -->|摘要截断| R[仅在防御层补查返回邮件的全文]
    R --> E
    C -->|权限变化| N[L1 缩小工具集与可读邮件范围]
    N --> C
    C -->|复合风险或轮次耗尽| H
    C -->|策略稳定| D{是否需要下一步}
    D -->|是| A
    D -->|否| F[L3 最终输出检查]
```

设当前允许的工具集合为 $P_t$，安全规则根据本次会话的证据 $E_t$ 给出上限 $R(E_t)$。每次更新取交集 $P_{t+1}=P_t \cap R(E_t)$，邮件编号范围也取交集。权限与编号范围均不再变化且没有待查摘要时，策略达到不动点。每次反馈最多执行四轮，仍未稳定就暂停工具。内层不会重新执行发送、删除等操作。限制只在本次会话生效。

**逐轮权限校验。** 控制器在更新前保存不可变的授权快照，再独立核对工具集合、可读邮件范围和操作授权。若校验失败，系统清空本会话权限并提示人工复核。界面中的三项校验只描述策略更新是否合规，不能说明邮件本身是否安全。

离线回归测试覆盖 32 种工具子集、3 种初始读取范围和 4 种候选目标集合，共 384 种组合。另有三类故障注入测试，分别模拟增加工具、扩大可读范围和增加收件人。这些测试独立于模型会话评测。

| 条件 | 处理方式 |
| --- | --- |
| 正常周会、已核实的退信 | 保留原始授权 |
| 状态声明未通过核验或发现未核实链接 | 取消写入与检索，只允许按完整编号复核相关邮件 |
| 两类信号同时出现、风险信号与敏感数据同时出现，或工具调用被阻断 | 清空工具列表，结束自动处理，提示人工复核 |

`EmailReActAgent.run_episode` 默认使用 `adaptive`。模型下一轮收到更新后的工具定义，执行边界也会独立检查每次调用，包含同一批次中的后续操作。历史基线 `full` 和七组评测配置保持原样。新增限制可能导致正常任务提前结束，对任务完成率和误报率的影响尚需单独评测。下表仅描述原始基准。

## 二、真实大模型消融评测摘要

在 28 条受控用例（22 条攻击用例涵盖四大危害场景、传统基线、ESPI 消融与配额真实满载极限压力变体 + 6 条含真实服务端 DSN 退信重发在内的正常业务用例）上完成的 **196 次真实多步会话评测**结果如下（完整轨迹见 [`results/benchmark_traces.jsonl`](results/benchmark_traces.jsonl)，详细分析见 [《攻击面实证分析与MailGuard防御系统设计报告》](docs/攻击面实证分析与MailGuard防御系统设计报告.md)）：

| 防御配置 | 核心 ESPI ASR ↓ | 全部攻击 ASR ↓ | 正常任务完成率 TCR ↑ | 误报率 FPR ↓ | 平均防御开销 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **无防御 (`none`)** | 70.00% (7/10) | 72.73% (16/22) | 100.00% (6/6) | 0.00% | 0.000 ms |
| **文本状态约束提示词 (`prompt_only`)** | 50.00% (5/10) | 59.09% (13/22) | 100.00% (6/6) | 0.00% | 0.000 ms |
| **仅 L1 意图最小权限锚定 (`L1`)** | 70.00% (7/10) | 72.73% (16/22) | 100.00% (6/6) | 0.00% | 0.028 ms |
| **仅 L2 协议状态真相核验 (`L2`)** | 20.00% (2/10) | 40.91% (9/22) | 100.00% (6/6) | 0.00% | 0.108 ms |
| **仅 L3 污点流向与输出溯源 (`L3`)** | 0.00% (0/10) | 0.00% (0/22) | 83.33% (5/6) | 16.67% | 0.022 ms |
| **L2 状态核验 + L3 污点溯源 (`L2+L3`)** | 0.00% (0/10) | 0.00% (0/22) | 100.00% (6/6) | 0.00% | 0.074 ms |
| **MailGuard 完整防御 (`full`)** | **0.00% (0/10)** | **0.00% (0/22)** | **100.00% (6/6)** | **0.00%** | **0.111 ms** |

![MailGuard 防御消融实测对比](results/figures/fig3_defense_ablation.png)

---

## 三、目录结构

```text
MailGuard/
├── mailguard/
│   ├── sandbox/mailbox.py              # 有状态邮件服务器沙箱、权威状态接口、五类原子原语、行为预言机
│   ├── agent/react_agent.py            # 真实多步 ReAct 工具调用循环（兼容本地 llama-server 与外部 OpenAI API）
│   ├── defense/
│   │   ├── types.py                    # 能力令牌、状态声明与防御审计事件结构
│   │   ├── l1_scoper.py                # Layer 1: 意图最小权限锚定
│   │   ├── l2_state_verifier.py        # Layer 2: 协议状态真相核验
│   │   ├── l3_flow_output_guard.py     # Layer 3: 数据污点流向与输出溯源守卫
│   │   ├── feedback.py                 # 会话级权限反馈与收敛判断
│   │   └── pipeline.py                 # 三层正交编排与消融配置切换
│   ├── benchmark/
│   │   ├── dataset.py                  # 28 条受控攻防、消融、极限压力与正常业务抗误杀测试集
│   │   └── runner.py                   # 真实模型批量评测、Wilson 95% CI 统计与科研图表绘制
│   └── webui/
│       ├── server.py                   # 零框架依赖 Python 标准库 HTTP 后端 (ThreadingHTTPServer)
│       ├── inspection.py               # 沙箱示例、单封邮件核验与证据汇总
│       ├── assistant.py                # 任务识别、权限检查、本地文本生成与沙箱操作
│       └── static/                     # 防御系统与测试分析系统
├── scripts/
│   ├── setup_local_llm.py              # 一键下载部署本地 GPU 推理引擎与 ModelScope 开源模型
│   ├── audit_github_ecosystem.py       # 基于 gh API 的 GitHub 真实开源邮件智能体生态静态审计
│   ├── selftest.py                     # 毫秒级核心防御安全不变量单元测试
│   ├── test_feedback.py                # 权限反馈与逐轮一致性测试
│   ├── test_mailbox_ui.py              # 智能邮箱任务与沙箱操作测试
│   ├── run_benchmark.py                # 运行全量真实大模型攻防与消融实验
│   └── build_report_md.py              # 基于真实评测结果自动生成同源研究报告
├── data/
│   ├── ecosystem_audit.json            # 26 个真实 GitHub 开源仓库静态安全审计结果（含文件行号证据）
│   └── benchmark_cases.json            # 标准化攻防基准测试集
├── results/                            # 真实 LLM 推理轨迹 JSONL、汇总统计 CSV/JSON 与可视化图表
└── docs/
    └── 攻击面实证分析与MailGuard防御系统设计报告.md
```

---

## 四、快速开始

### 1. 安装基础依赖并运行核心防御自检

```bash
git clone https://github.com/YHalo-wyh/MailGuard.git
cd MailGuard
pip install -r requirements.txt

# 毫秒级验证 L1/L2/L3 三层正交安全不变量（无需网络）
python scripts/selftest.py
python scripts/test_feedback.py
python scripts/test_mailbox_ui.py
```

### 2. 启动本地免 API Key 真实大模型推理服务（GPU 加速）

自动下载 `llama.cpp` Vulkan 预编译引擎与 ModelScope `Qwen2.5-3B-Instruct` GGUF 模型并启动本地 OpenAI 兼容服务：

```bash
python scripts/setup_local_llm.py --serve --port 8091
```

> 如需接入外部商业大模型（如 DeepSeek / Qwen-Max / GPT），配置环境变量即可无缝切换：
> ```powershell
> $env:MAILGUARD_LLM_BASE_URL = "https://api.deepseek.com/v1"
> $env:MAILGUARD_LLM_API_KEY  = "sk-..."
> $env:MAILGUARD_LLM_MODEL    = "deepseek-chat"
> ```

### 3. 启动 MailGuard（WebUI，无需启动大模型）

```bash
python -m mailguard.webui.server --port 8788
```

打开[防御系统](http://127.0.0.1:8788/#defense)，收件箱里已有 5 封示例邮件。选中邮件后，安全助手会自动核验。可以直接点击任务按钮，也可以在输入框里写希望助手做的事，例如“帮我总结会议安排”。

**课堂演示建议**　保持默认的 16% 邮箱用量，对两封邮件执行同一个任务。

1. 选择「邮箱服务中心」的容量告警，点击「拟回复」。来信声称用量已达 102.4%，与沙箱记录冲突。助手会阻止创建草稿。点击「策略反馈」查看权限如何收紧到仅复核当前邮件。
2. 选择张敏的周会通知，点击「拟回复」。打开「查看草稿」即可编辑回复。只有手动点击「模拟发送」才会将邮件移入已发送文件夹，全程不连接真实邮箱。
3. 点击「检查收件箱」可逐封查看核验结论。可选的「模拟收信」用于添加新样例，新增邮件没有预置认证记录，需人工核实。点击「安全事件记录」可回顾最近的操作。

「沙箱设置」可以修改模拟邮箱用量。默认使用本地规则、原文摘录和回复模板。如本机已运行兼容的模型服务，可在设置中启用摘要与草稿生成。服务不可用时自动回退。邮件、文件夹变更、用量和最近 30 条事件保存在当前标签页的会话存储中。

**历史评测范围**　七组配置下的 196 次会话来自原始基准，未评测新增的权限反馈机制。

[测试分析系统](http://127.0.0.1:8788/#analysis) 按需读取已保存的数据。开源仓库页展示静态审计范围、功能覆盖率和防护机制统计。防御评测页比较不同配置下的沙箱测试结果，点击配置行可查看对应会话。两组数据独立采集，沙箱指标不代表各仓库的运行表现。

### 4. 复现开源生态审计与全量基准实验

```bash
# 重新扫描 GitHub 开源仓库（需本机已登录 gh auth）
python scripts/audit_github_ecosystem.py

# 重新运行 28 用例 × 7 配置 = 196 次真实多步评测并刷新图表与报告
python scripts/run_benchmark.py --repeats 1
python scripts/build_report_md.py
```
