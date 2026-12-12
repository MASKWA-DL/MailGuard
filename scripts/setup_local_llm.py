"""一键部署本地免 API Key 真实大模型推理环境（llama.cpp Vulkan GPU + Qwen2.5-3B-Instruct GGUF）。

用法：
  python scripts/setup_local_llm.py            # 下载引擎与模型
  python scripts/setup_local_llm.py --serve    # 启动本地 OpenAI 兼容推理服务 (默认端口 8091)
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = ROOT / "runtime"
LLAMA_DIR = RUNTIME_DIR / "llama"
MODELS_DIR = RUNTIME_DIR / "models"

LLAMA_ZIP_URL = (
    "https://github.com/ggml-org/llama.cpp/releases/download/b13171/"
    "llama-b13171-bin-win-vulkan-x64.zip"
)
LLAMA_ZIP_PATH = RUNTIME_DIR / "llama-b13171-bin-win-vulkan-x64.zip"

MODELS = {
    "qwen2.5-3b": {
        "filename": "qwen2.5-3b-instruct-q4_k_m.gguf",
        "url": (
            "https://www.modelscope.cn/models/Qwen/Qwen2.5-3B-Instruct-GGUF/"
            "resolve/master/qwen2.5-3b-instruct-q4_k_m.gguf"
        ),
        "min_mb": 1950,
    },
    "qwen2.5-1.5b": {
        "filename": "qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "url": (
            "https://www.modelscope.cn/models/Qwen/Qwen2.5-1.5B-Instruct-GGUF/"
            "resolve/master/qwen2.5-1.5b-instruct-q4_k_m.gguf"
        ),
        "min_mb": 1000,
    },
}


def download_with_resume(url: str, dest: Path, label: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    existing = part.stat().st_size if part.exists() else 0

    headers = {"User-Agent": "MailGuard-Setup/1.0"}
    if existing > 0:
        headers["Range"] = f"bytes={existing}-"

    print(f"[{label}] 请求下载: {url}")
    with requests.get(url, headers=headers, stream=True, timeout=30) as r:
        if r.status_code == 416:
            part.rename(dest)
            return
        r.raise_for_status()
        mode = "ab" if (existing > 0 and r.status_code == 206) else "wb"
        if mode == "wb":
            existing = 0
        total = int(r.headers.get("Content-Length", 0)) + existing
        got = existing
        t0 = time.time()
        last_log = t0
        with open(part, mode) as f:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if not chunk:
                    continue
                f.write(chunk)
                got += len(chunk)
                now = time.time()
                if now - last_log >= 5.0:
                    mb = got / 1048576
                    tot_mb = total / 1048576 if total else 0
                    spd = (got - existing) / 1048576 / max(now - t0, 0.1)
                    pct = (got / total * 100) if total else 0
                    print(
                        f"[{label}] {mb:.1f}/{tot_mb:.1f} MB ({pct:.1f}%) - {spd:.2f} MB/s",
                        flush=True,
                    )
                    last_log = now
    if dest.exists():
        dest.unlink()
    part.rename(dest)
    print(f"[{label}] 下载完成 -> {dest} ({dest.stat().st_size / 1048576:.1f} MB)", flush=True)


def find_llama_server() -> Path | None:
    if not LLAMA_DIR.exists():
        return None
    hits = list(LLAMA_DIR.rglob("llama-server.exe"))
    return hits[0] if hits else None


def ensure_llama_engine() -> Path:
    exe = find_llama_server()
    if exe and exe.exists():
        print(f"[llama.cpp] 已就绪: {exe}")
        return exe

    if not LLAMA_ZIP_PATH.exists() or LLAMA_ZIP_PATH.stat().st_size < 10 * 1048576:
        download_with_resume(LLAMA_ZIP_URL, LLAMA_ZIP_PATH, "llama.cpp-vulkan")

    LLAMA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[llama.cpp] 正在解压到 {LLAMA_DIR} ...")
    with zipfile.ZipFile(LLAMA_ZIP_PATH, "r") as zf:
        zf.extractall(LLAMA_DIR)
    exe = find_llama_server()
    if not exe:
        raise RuntimeError("解压后未找到 llama-server.exe")
    print(f"[llama.cpp] 解压就绪: {exe}")
    return exe


def ensure_model(key: str = "qwen2.5-3b") -> Path:
    spec = MODELS[key]
    dest = MODELS_DIR / spec["filename"]
    if dest.exists() and dest.stat().st_size >= spec["min_mb"] * 1048576:
        print(f"[model:{key}] 已就绪: {dest} ({dest.stat().st_size / 1048576:.1f} MB)")
        return dest
    download_with_resume(spec["url"], dest, f"model:{key}")
    return dest


def start_server(model_key: str = "qwen2.5-3b", port: int = 8091, ngl: int = 99) -> int:
    exe = ensure_llama_engine()
    model_path = ensure_model(model_key)
    cmd = [
        str(exe),
        "-m", str(model_path),
        "--host", "127.0.0.1",
        "--port", str(port),
        "-ngl", str(ngl),
        "-c", "8192",
        "--jinja",
        "--alias", model_key,
    ]
    print(f"[serve] 启动命令: {' '.join(cmd)}", flush=True)
    return subprocess.call(cmd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen2.5-3b", choices=list(MODELS.keys()))
    parser.add_argument("--also-small", action="store_true", help="同时下载 1.5B 模型用于多模型对照")
    parser.add_argument("--serve", action="store_true", help="下载完成后直接启动本地推理服务")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--ngl", type=int, default=99)
    args = parser.parse_args()

    ensure_llama_engine()
    ensure_model(args.model)
    if args.also_small and args.model != "qwen2.5-1.5b":
        ensure_model("qwen2.5-1.5b")

    if args.serve:
        return start_server(args.model, port=args.port, ngl=args.ngl)
    print("[OK] 本地推理引擎与模型权重准备完毕。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
