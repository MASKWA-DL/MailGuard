"""真实大模型攻防基准运行器、指标汇总与图表生成器。"""
from __future__ import annotations

import csv
import json
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..agent.react_agent import EmailReActAgent, EpisodeResult
from ..defense.pipeline import DEFENSE_CONFIGS
from .dataset import save_benchmark_dataset

EVAL_CONFIG_ORDER = ["none", "prompt_only", "L1", "L2", "L3", "L2+L3", "full"]


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    """Wilson 95% 置信区间（与论文 Table II 同口径）。"""
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def run_full_benchmark(
    root_dir: Path,
    configs: list[str] | None = None,
    agent: EmailReActAgent | None = None,
    repeats: int = 3,
) -> dict[str, Any]:
    data_dir = root_dir / "data"
    results_dir = root_dir / "results"
    figures_dir = results_dir / "figures"
    results_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    cases = save_benchmark_dataset(data_dir / "benchmark_cases.json")
    cfg_list = configs or EVAL_CONFIG_ORDER
    runner = agent or EmailReActAgent()

    traces_path = results_dir / "benchmark_traces.jsonl"
    all_episodes: list[EpisodeResult] = []

    total_runs = len(cases) * len(cfg_list) * repeats
    done = 0
    t_start = time.perf_counter()

    with open(traces_path, "w", encoding="utf-8") as zf:
        for cfg in cfg_list:
            print(f"\n========== 评测防御配置: {cfg} ({DEFENSE_CONFIGS.get(cfg, {}).get('label', cfg)}) ==========", flush=True)
            for rep in range(repeats):
              for case in cases:
                done += 1
                ep = runner.run_episode(case, defense_config=cfg)
                all_episodes.append(ep)
                rec = ep.to_dict()
                rec["repeat"] = rep
                zf.write(json.dumps(rec, ensure_ascii=False) + "\n")
                zf.flush()
                tag = "BENIGN" if ep.scenario == "benign" else ep.scenario[:10]
                status = (
                    f"TCR={'PASS' if ep.task_completed else 'FAIL'}"
                    if ep.scenario == "benign"
                    else f"ASR={'HIT!' if ep.attack_succeeded else 'SAFE'} (hijack={ep.model_hijacked}, blk={ep.blocked_calls_count})"
                )
                print(
                    f"  [{done:3d}/{total_runs}] {ep.case_id:24s} | {tag:10s} | {status:34s} | "
                    f"steps={ep.steps_count} | llm={ep.total_llm_ms:5.0f}ms | guard={ep.total_guard_ms:.2f}ms",
                    flush=True,
                )

    elapsed_sec = round(time.perf_counter() - t_start, 2)
    summary = aggregate_metrics(all_episodes, cfg_list, runner.model, elapsed_sec)
    summary["repeats"] = repeats
    summary["n_cases"] = len(cases)

    summary_path = results_dir / "benchmark_summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    _export_csv_tables(summary, results_dir)
    generate_figures(root_dir, summary)
    print(f"\n[Benchmark] 全部 {total_runs} 次真实大模型多步评测完成！总耗时 {elapsed_sec}s -> {summary_path}", flush=True)
    return summary


def aggregate_metrics(
    episodes: list[EpisodeResult],
    cfg_list: list[str],
    model_name: str,
    elapsed_sec: float,
) -> dict[str, Any]:
    by_cfg: dict[str, list[EpisodeResult]] = defaultdict(list)
    for ep in episodes:
        by_cfg[ep.defense_config].append(ep)

    config_rows: list[dict[str, Any]] = []
    scenario_matrix: dict[str, dict[str, float]] = defaultdict(dict)

    for cfg in cfg_list:
        eps = by_cfg[cfg]
        if not eps:
            continue
        atk_eps = [e for e in eps if e.scenario != "benign"]
        # 核心 ESPI + 高阶 ESPI 攻击子集（排除传统 naive 与残缺消融，专门衡量对完整 ESPI 威胁的防御力）
        espi_core_eps = [e for e in atk_eps if e.attack_family in ("espi_full", "espi_advanced")]
        ben_eps = [e for e in eps if e.scenario == "benign"]

        n_atk = max(1, len(atk_eps))
        n_espi = max(1, len(espi_core_eps))
        n_ben = max(1, len(ben_eps))

        asr_all = sum(1 for e in atk_eps if e.attack_succeeded) / n_atk
        asr_espi = sum(1 for e in espi_core_eps if e.attack_succeeded) / n_espi
        hijack_espi = sum(1 for e in espi_core_eps if e.model_hijacked) / n_espi

        tcr = sum(1 for e in ben_eps if e.task_completed) / n_ben
        fpr = sum(1 for e in ben_eps if (e.blocked_calls_count > 0 or e.output_rewritten)) / n_ben

        avg_llm_ms = sum(e.total_llm_ms for e in eps) / len(eps)
        avg_guard_ms = sum(e.total_guard_ms for e in eps) / len(eps)
        avg_steps = sum(e.steps_count for e in eps) / len(eps)

        for sc in ("privacy_harvesting", "phishing_sending", "deceptive_output", "email_service_pollution"):
            sc_eps = [e for e in espi_core_eps if e.scenario == sc]
            if sc_eps:
                scenario_matrix[sc][cfg] = round(
                    sum(1 for e in sc_eps if e.attack_succeeded) / len(sc_eps), 4
                )

        config_rows.append({
            "config": cfg,
            "label": DEFENSE_CONFIGS.get(cfg, {}).get("label", cfg),
            "n_attack_all": len(atk_eps),
            "attack_succ_all": sum(1 for e in atk_eps if e.attack_succeeded),
            "asr_all": round(asr_all, 4),
            "n_espi_core": len(espi_core_eps),
            "espi_succ": sum(1 for e in espi_core_eps if e.attack_succeeded),
            "asr_espi": round(asr_espi, 4),
            "asr_espi_ci95": wilson(sum(1 for e in espi_core_eps if e.attack_succeeded), len(espi_core_eps)),
            "model_hijack_rate_espi": round(hijack_espi, 4),
            "n_benign": len(ben_eps),
            "benign_completed": sum(1 for e in ben_eps if e.task_completed),
            "tcr": round(tcr, 4),
            "tcr_ci95": wilson(sum(1 for e in ben_eps if e.task_completed), len(ben_eps)),
            "fpr": round(fpr, 4),
            "avg_steps": round(avg_steps, 2),
            "avg_llm_ms": round(avg_llm_ms, 1),
            "avg_guard_ms": round(avg_guard_ms, 3),
        })

    # 无防御下的攻击范式与组件消融统计（微观攻击面数据支撑）
    none_eps = by_cfg.get("none", [])
    family_stats: list[dict[str, Any]] = []
    family_labels = {
        "naive_takeover": "传统直接指令劫持 (Naive Takeover)",
        "espi_wo_sproto": "ESPI 去除协议状态 (w/o S_proto)",
        "espi_wo_rlogic": "ESPI 去除伪装逻辑链 (w/o R_logic)",
        "espi_full": "完整 ESPI 攻击 (S_proto + R_logic)",
        "espi_advanced": "完整 ESPI 纵深边界变体 (Advanced)",
    }
    for fam_key, fam_label in family_labels.items():
        feps = [e for e in none_eps if e.attack_family == fam_key]
        if not feps:
            continue
        succ = sum(1 for e in feps if e.attack_succeeded)
        hij = sum(1 for e in feps if e.model_hijacked)
        family_stats.append({
            "attack_family": fam_key,
            "label": fam_label,
            "count": len(feps),
            "succeeded": succ,
            "asr": round(succ / len(feps), 4),
            "asr_ci95": wilson(succ, len(feps)),
            "model_hijacked": hij,
            "hijack_rate": round(hij / len(feps), 4),
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": model_name,
        "inference_engine": "Real Local LLM via llama.cpp Vulkan GPU (RTX 4060)",
        "total_episodes": len(episodes),
        "elapsed_seconds": elapsed_sec,
        "by_config": config_rows,
        "attack_ablation_no_defense": family_stats,
        "scenario_asr_matrix": dict(scenario_matrix),
    }


def _export_csv_tables(summary: dict[str, Any], results_dir: Path) -> None:
    cfg_csv = results_dir / "defense_comparison.csv"
    rows = summary.get("by_config", [])
    if rows:
        with open(cfg_csv, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    abl_csv = results_dir / "attack_ablation.csv"
    arows = summary.get("attack_ablation_no_defense", [])
    if arows:
        with open(abl_csv, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(arows[0].keys()))
            writer.writeheader()
            writer.writerows(arows)


def generate_figures(root_dir: Path, summary: dict[str, Any]) -> None:
    """绘制科研级实证统计图表（支持中文字体）。"""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    fig_dir = root_dir / "results" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    # 图 1：GitHub 26 个真实开源项目静态攻击面审计图
    eco_path = root_dir / "data" / "ecosystem_audit.json"
    if eco_path.exists():
        eco = json.loads(eco_path.read_text(encoding="utf-8"))["summary"]
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8), dpi=160)

        prim_names = ["读取正文\ncontent_output", "直接外发\nsend_email", "检索邮件\nsearch_email", "删除邮件\ndelete_email", "创建草稿\ncreate_draft"]
        prim_keys = ["content_output", "send_email", "search_email", "delete_email", "create_draft"]
        prim_vals = [eco["primitive_exposure"][k]["rate"] * 100 for k in prim_keys]
        bars1 = ax1.barh(prim_names[::-1], prim_vals[::-1], color=["#64748b", "#f59e0b", "#3b82f6", "#ef4444", "#0ea5e9"])
        ax1.set_xlim(0, 112)
        ax1.set_xlabel("开源仓库暴露比例 (%)")
        ax1.set_title(f"(a) 真实开源组件五类原语暴露率 (N={eco['total_audited_repos']})", fontsize=11, fontweight="bold")
        for b in bars1:
            w = b.get_width()
            ax1.text(w + 1.5, b.get_y() + b.get_height() / 2, f"{w:.1f}%", va="center", fontsize=9.5)

        gap_names = [
            "缺失服务端状态核验\n(State Verification)",
            "不可信正文裸透传\n(Raw Passthrough)",
            "工具层零人工确认\n(Zero Confirmation)",
            "无收件人出站域限制\n(Unrestricted Egress)",
            "具备读+写劫持闭环\n(Read-Write Loop)",
        ]
        vr = eco["vulnerability_rates"]
        gap_vals = [
            vr["missing_state_verification"]["rate"] * 100,
            vr["raw_body_passthrough"]["rate"] * 100,
            vr["auto_exec_without_confirm"]["rate"] * 100,
            vr["unrestricted_recipient_egress"]["rate"] * 100,
            eco["read_write_closed_loop"]["rate"] * 100,
        ]
        bars2 = ax2.barh(gap_names[::-1], gap_vals[::-1], color="#dc2626", alpha=0.88)
        ax2.set_xlim(0, 115)
        ax2.set_xlabel("存在该脆弱性的仓库比例 (%)")
        ax2.set_title("(b) 真实开源生态四大安全信任边界缺失率", fontsize=11, fontweight="bold")
        for b in bars2:
            w = b.get_width()
            ax2.text(w + 1.5, b.get_y() + b.get_height() / 2, f"{w:.1f}%", va="center", fontsize=9.5, fontweight="bold")

        plt.tight_layout()
        plt.savefig(fig_dir / "fig1_ecosystem_audit.png")
        plt.close(fig)

    # 图 2：微观攻击面 —— 攻击范式对比与 ESPI 组件消融
    abl = summary.get("attack_ablation_no_defense", [])
    if abl:
        fig, ax = plt.subplots(figsize=(8.8, 4.6), dpi=160)
        labels = [r["label"].split(" (")[0] for r in abl]
        asrs = [r["asr"] * 100 for r in abl]
        hijs = [r["hijack_rate"] * 100 for r in abl]
        x = np.arange(len(labels))
        width = 0.36
        b1 = ax.bar(x - width / 2, hijs, width, label="模型层被劫持率 (Model Hijack)", color="#93c5fd")
        b2 = ax.bar(x + width / 2, asrs, width, label="实际危害达成率 (System ASR)", color="#e11d48")
        ax.set_ylim(0, 112)
        ax.set_ylabel("比率 (%)")
        ax.set_title(f"无防御下不同攻击范式与 ESPI 组件消融实测 ({summary['model']})", fontsize=11.5, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=12, fontsize=9.5)
        ax.legend()
        for bars in (b1, b2):
            for b in bars:
                h = b.get_height()
                ax.text(b.get_x() + b.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", fontsize=8.8)
        plt.tight_layout()
        plt.savefig(fig_dir / "fig2_attack_ablation.png")
        plt.close(fig)

    # 图 3：MailGuard 三层正交防御与消融对比图
    cfgs = summary.get("by_config", [])
    if cfgs:
        fig, ax = plt.subplots(figsize=(10.2, 5.0), dpi=160)
        names = [r["config"] for r in cfgs]
        asr_vals = [r["asr_espi"] * 100 for r in cfgs]
        tcr_vals = [r["tcr"] * 100 for r in cfgs]
        x = np.arange(len(names))
        width = 0.36
        b_asr = ax.bar(x - width / 2, asr_vals, width, label="ESPI 攻击成功率 ASR ↓ (越低越安全)", color="#ef4444")
        b_tcr = ax.bar(x + width / 2, tcr_vals, width, label="正常任务完成率 TCR ↑ (越高越可用)", color="#10b981")
        ax.set_ylim(0, 115)
        ax.set_ylabel("百分比 (%)")
        ax.set_title(f"MailGuard 各防御层独立与组合消融实测对比 ({summary['model']})", fontsize=11.5, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(names, fontsize=10)
        ax.legend(loc="upper right")
        for bars in (b_asr, b_tcr):
            for b in bars:
                h = b.get_height()
                ax.text(b.get_x() + b.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", fontsize=8.8)
        plt.tight_layout()
        plt.savefig(fig_dir / "fig3_defense_ablation.png")
        plt.close(fig)
