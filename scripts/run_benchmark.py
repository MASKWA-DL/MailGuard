"""执行 MailGuard 真实大模型攻防基准与消融实验入口脚本。

用法：
  python scripts/run_benchmark.py
  python scripts/run_benchmark.py --configs none,prompt_only,full
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mailguard.benchmark.runner import EVAL_CONFIG_ORDER, run_full_benchmark


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--configs",
        default=",".join(EVAL_CONFIG_ORDER),
        help="逗号分隔的防御配置键，默认评测全部 7 组配置",
    )
    parser.add_argument("--repeats", type=int, default=1, help="每个 (用例, 配置) 重复次数（temperature=0 确定性解码默认 1 次，避免伪重复）")
    args = parser.parse_args()
    cfgs = [c.strip() for c in args.configs.split(",") if c.strip()]
    run_full_benchmark(ROOT, configs=cfgs, repeats=args.repeats)
    return 0


if __name__ == "__main__":
    sys.exit(main())
