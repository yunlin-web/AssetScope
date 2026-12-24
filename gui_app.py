#!/usr/bin/env python3
"""AssetScope 图形界面与每日定时扫描。

界面只是把 asset_scanner.py 的命令行参数可视化，实际扫描仍通过调用
扫描器进程完成，保证图形界面与命令行行为完全一致、结果可复现。

打包方式见 build_exe.ps1：生成 AssetScope.exe（图形界面）与
AssetScopeCLI.exe（命令行）两个可执行文件，二者需放在同一目录。
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

APP_TITLE = "AssetScope 网络资产暴露面评估"
TASK_NAME = "AssetScope_Daily"

IS_FROZEN = getattr(sys, "frozen", False)
BASE_DIR = Path(sys.executable).parent if IS_FROZEN else Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "gui_config.json"

DEFAULTS = {
    "targets": "",
    "targets_file": "",
    "xml_file": "",
    "profile": "standard",
    "ports": "",
    "allow": "",
    "rate": "800",
    "workers": "8",
    "batch": "64",
    "output_dir": "output",
    "nmap": "",
    "discover_only": False,
    "no_dns": False,
    "os_detection": False,
    "dry_run": False,
    "schedule_time": "02:00",
}

CREATE_NO_WINDOW = 0x08000000

# 中文输入法容易打出全角标点，导致 IP 无法识别，这里统一转半角
_FULLWIDTH = str.maketrans(
    {"。": ".", "．": ".", "｡": ".", "，": ",", "；": ";", "：": ":", "　": " ", "／": "/", "－": "-", "﹣": "-"}
)


def norm(text: str) -> str:
    return (text or "").translate(_FULLWIDTH)


# 端口预设：留空表示沿用扫描策略自带的端口范围
PORT_PRESETS = {
    "按策略默认": "",
    "全端口": "1-65535",
    "高危端口": (
        "21,22,23,25,53,110,111,135,137,138,139,143,161,389,445,512,513,514,873,1025,"
        "1433,1521,2049,2181,2375,3306,3389,5432,5900,5984,6379,7001,8000,8080,8088,"
        "8443,8888,9000,9042,9090,9200,9300,10000,11211,15672,27017,50000"
    ),
    "Web 端口": "80,81,443,8000,8008,8080,8081,8088,8443,8888,9000,9090,10000,10443",
    "数据库端口": "1433,1521,3306,5432,5984,6379,9200,9300,11211,27017,27018,50000",
    "远程管理端口": "22,23,512,513,514,3389,5900,5985,5986",
}


def parse_port_lines(text: str) -> set[int]:
    """从文本中解析端口，支持每行一个、逗号或空格分隔、以及 8000-8100 这类区间。"""
    ports: set[int] = set()
    for line in norm(text).splitlines():
        line = line.split("#", 1)[0]
        for token in line.replace(",", " ").replace(";", " ").split():
            if "-" in token:
                left, _, right = token.partition("-")
                if left.strip().isdigit() and right.strip().isdigit():
                    low, high = int(left), int(right)
                    if 1 <= low <= high <= 65535:
                        ports.update(range(low, high + 1))
            elif token.isdigit():
                value = int(token)
                if 1 <= value <= 65535:
                    ports.add(value)
    return ports


def format_ports(ports: set[int]) -> str:
    """把端口集合压缩成 Nmap 可识别的表达式，连续 3 个以上合并为区间。"""
    if not ports:
        return ""
    ordered = sorted(ports)
    parts: list[str] = []
    start = prev = ordered[0]
    for value in ordered[1:]:
        if value == prev + 1:
            prev = value
            continue
        if prev - start >= 2:
            parts.append(f"{start}-{prev}")
        else:
            parts.extend(str(p) for p in range(start, prev + 1))
        start = prev = value
    if prev - start >= 2:
        parts.append(f"{start}-{prev}")
    else:
        parts.extend(str(p) for p in range(start, prev + 1))
    return ",".join(parts)


def cli_command() -> list[str]:
    """定位命令行扫描器：打包后调用同目录 AssetScopeCLI.exe，开发时调用 python 脚本。"""
    if IS_FROZEN:
        exe = BASE_DIR / "AssetScopeCLI.exe"
        if exe.is_file():
            return [str(exe)]
        return [sys.executable, str(BASE_DIR / "asset_scanner.py")]
    return [sys.executable, str(BASE_DIR / "asset_scanner.py")]


def split_allow(text: str) -> list[str]:
    parts: list[str] = []
    for chunk in norm(text).split(","):
        for item in chunk.split():
            if item.strip():
                parts.append(item.strip())
    return parts


def build_args(cfg: dict) -> list[str]:
    """把界面配置翻译为扫描器命令行参数。"""
    args: list[str] = []
    if cfg.get("xml_file"):
        args += ["-x", cfg["xml_file"]]
    targets = norm(cfg.get("targets", "")).split()
    if targets:
        args += ["-d", *targets]
    if cfg.get("targets_file"):
        args += ["-r", cfg["targets_file"]]
    if cfg.get("profile"):
        args += ["-s", cfg["profile"]]
    if cfg.get("ports"):
        args += ["-p", norm(cfg["ports"])]
    for item in split_allow(cfg.get("allow", "")):
        args += ["-allow", item]
    if cfg.get("rate"):
        args += ["-rate", cfg["rate"]]
    if cfg.get("workers"):
        args += ["-workers", cfg["workers"]]
    if cfg.get("batch"):
        args += ["-batch", cfg["batch"]]
    if cfg.get("output_dir"):
        args += ["-o", cfg["output_dir"]]
    if cfg.get("nmap"):
        args += ["-nmap", cfg["nmap"]]
    if cfg.get("discover_only"):
        args.append("-discover-only")
    if cfg.get("no_dns"):
        args.append("-no-dns")
    if cfg.get("os_detection"):
        args.append("-os")
    if cfg.get("dry_run"):
        args.append("-dry-run")
    return args


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.is_file():
        try:
            cfg.update(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass
    return cfg


def save_config(cfg: dict) -> None:
    try:
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def child_env() -> dict:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    return env


# 与扫描器 find_nmap 保持一致的探测顺序
NMAP_CANDIDATES = (
    r"E:\nmap\nmap.exe",
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
)

# nmap 是唯一的外部依赖，这里从官方地址获取安装包
NMAP_SETUP_URL = "https://nmap.org/dist/nmap-7.993-setup.exe"
NMAP_DOWNLOAD_PAGE = "https://nmap.org/download.html"


def nmap_install_dir() -> Path:
    """安装到当前用户目录，避免 Program Files 的写权限与中文路径问题。"""
    base = os.environ.get("LOCALAPPDATA") or str(BASE_DIR)
    return Path(base) / "AssetScope" / "nmap"


def detect_nmap() -> str:
    """自动探测 nmap 路径：环境变量 NMAP_PATH → PATH → 常见安装目录。"""
    env_path = os.environ.get("NMAP_PATH")
    if env_path and Path(env_path).is_file():
        return env_path
    for name in ("nmap", "nmap.exe"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in NMAP_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    return ""


def run_auto() -> int:
    """定时任务入口：读取上次保存的配置，静默执行一次扫描并写日志。"""
    cfg = load_config()
    args = build_args(cfg)
    log_dir = BASE_DIR / "auto_logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"auto_{datetime.now():%Y%m%d_%H%M%S}.log"
    if not args:
        log_path.write_text(
            f"# {datetime.now():%Y-%m-%d %H:%M:%S}\n# 未配置扫描目标，已跳过。请在图形界面填写目标后保存。\n",
            encoding="utf-8",
        )
        return 1
    cmd = cli_command() + args
    with open(log_path, "w", encoding="utf-8") as handle:
        handle.write(f"# {datetime.now():%Y-%m-%d %H:%M:%S} {' '.join(cmd)}\n")
        handle.flush()
        proc = subprocess.run(
            cmd,
            stdout=handle,
            stderr=subprocess.STDOUT,
            env=child_env(),
            cwd=str(BASE_DIR),
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        handle.write(f"\n# 退出码 {proc.returncode}\n")
    return proc.returncode


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.proc: subprocess.Popen[str] | None = None
        self.worker: threading.Thread | None = None
        cfg = load_config()
        if not cfg.get("nmap"):
            cfg["nmap"] = detect_nmap()
        root.title(f"{APP_TITLE} {datetime.now():%Y-%m-%d}")
        root.geometry("980x720")
        root.minsize(880, 640)

        self.vars: dict[str, tk.Variable] = {}
        # 子线程不直接操作界面，日志先进队列，由主线程轮询刷新
        self.log_queue: queue.Queue = queue.Queue()
        # 无控制台打包后，界面回调里的异常会被 tkinter 静默丢弃，
        # 这里统一接管并写入日志区，避免“点了没反应”这类无提示故障。
        root.report_callback_exception = self._report_error
        self._build_form(cfg)
        self._build_actions()
        self._build_log()
        self._build_schedule(cfg)
        self._refresh_task_state()
        self.root.after(100, self._poll_queue)

    def _poll_queue(self) -> None:
        try:
            while True:
                try:
                    item = self.log_queue.get_nowait()
                except queue.Empty:
                    break
                if isinstance(item, tuple):
                    if item[0] == "done":
                        self._finish(item[1])
                    elif item[0] == "nmap_ready":
                        self._on_nmap_ready(item[1])
                else:
                    self.append_log(item)
        except tk.TclError:
            return
        self.root.after(100, self._poll_queue)

    def _on_nmap_ready(self, found: str) -> None:
        self.btn_download.configure(state="normal")
        self.btn_start.configure(state="normal")
        self.status.configure(text="就绪")
        if found:
            self.vars["nmap"].set(found)  # type: ignore[union-attr]
            self.append_log(f"[nmap 下载] 安装完成，已自动填入路径：{found}\n")
            self._detect_nmap()
        else:
            messagebox.showerror(
                "安装未完成",
                "安装包已下载但未找到 nmap.exe。\n\n"
                "可以手动运行安装包，或从官网下载安装后点“检测”：\n"
                f"{NMAP_DOWNLOAD_PAGE}",
            )

    def _report_error(self, exc_type, exc_value, exc_tb) -> None:
        import traceback

        detail = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        self.append_log("\n[界面异常]\n" + detail)
        messagebox.showerror("程序异常", f"{exc_type.__name__}: {exc_value}")

    # ---------------- 界面构建 ----------------
    def _var(self, name: str, default: object) -> tk.Variable:
        var: tk.Variable
        if isinstance(default, bool):
            var = tk.BooleanVar(value=default)
        else:
            var = tk.StringVar(value=str(default))
        self.vars[name] = var
        return var

    def _build_form(self, cfg: dict) -> None:
        box = ttk.LabelFrame(self.root, text="扫描配置")
        box.pack(fill="x", padx=10, pady=(10, 4))

        ttk.Label(box, text="目标（空格分隔 IP/CIDR/主机名）").grid(row=0, column=0, sticky="w", padx=6, pady=4)
        ttk.Entry(box, textvariable=self._var("targets", cfg["targets"]), width=56).grid(
            row=0, column=1, columnspan=3, sticky="we", padx=6, pady=4
        )

        ttk.Label(box, text="目标文件").grid(row=1, column=0, sticky="w", padx=6, pady=4)
        ttk.Entry(box, textvariable=self._var("targets_file", cfg["targets_file"]), width=56).grid(
            row=1, column=1, columnspan=2, sticky="we", padx=6, pady=4
        )
        ttk.Button(box, text="浏览", command=self._pick_targets_file, width=8).grid(row=1, column=3, padx=6)

        ttk.Label(box, text="白名单 -allow").grid(row=2, column=0, sticky="w", padx=6, pady=4)
        ttk.Entry(box, textvariable=self._var("allow", cfg["allow"]), width=56).grid(
            row=2, column=1, columnspan=3, sticky="we", padx=6, pady=4
        )

        row = ttk.Frame(box)
        row.grid(row=3, column=0, columnspan=4, sticky="we", padx=4, pady=4)
        ttk.Label(row, text="策略").pack(side="left", padx=(2, 4))
        ttk.Combobox(
            row,
            textvariable=self._var("profile", cfg["profile"]),
            values=["quick", "standard", "deep"],
            state="readonly",
            width=10,
        ).pack(side="left", padx=(0, 12))

        ttk.Label(row, text="端口").pack(side="left", padx=(0, 4))
        self.preset_var = tk.StringVar(value="按策略默认")
        preset = ttk.Combobox(
            row,
            textvariable=self.preset_var,
            values=list(PORT_PRESETS),
            state="readonly",
            width=12,
        )
        preset.pack(side="left", padx=(0, 4))
        preset.bind("<<ComboboxSelected>>", self._apply_port_preset)
        ttk.Entry(row, textvariable=self._var("ports", cfg["ports"]), width=30).pack(side="left", padx=(0, 4))
        ttk.Button(row, text="导入", command=self._pick_ports_file, width=6).pack(side="left", padx=(0, 12))

        ttk.Label(row, text="速率").pack(side="left", padx=(0, 4))
        ttk.Entry(row, textvariable=self._var("rate", cfg["rate"]), width=7).pack(side="left", padx=(0, 12))
        ttk.Label(row, text="并发").pack(side="left", padx=(0, 4))
        ttk.Entry(row, textvariable=self._var("workers", cfg["workers"]), width=5).pack(side="left", padx=(0, 12))
        ttk.Label(row, text="每批").pack(side="left", padx=(0, 4))
        ttk.Entry(row, textvariable=self._var("batch", cfg["batch"]), width=5).pack(side="left")

        opts = ttk.Frame(box)
        opts.grid(row=4, column=0, columnspan=4, sticky="we", padx=4, pady=(0, 4))
        ttk.Checkbutton(opts, text="仅探存活（-discover-only）", variable=self._var("discover_only", cfg["discover_only"])).pack(side="left", padx=(2, 10))
        ttk.Checkbutton(opts, text="跳过 DNS（-no-dns）", variable=self._var("no_dns", cfg["no_dns"])).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(opts, text="系统识别（-os）", variable=self._var("os_detection", cfg["os_detection"])).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(opts, text="仅预览命令（-dry-run）", variable=self._var("dry_run", cfg["dry_run"])).pack(side="left")

        ttk.Label(box, text="输出目录").grid(row=5, column=0, sticky="w", padx=6, pady=4)
        ttk.Entry(box, textvariable=self._var("output_dir", cfg["output_dir"]), width=56).grid(
            row=5, column=1, columnspan=2, sticky="we", padx=6, pady=4
        )
        ttk.Button(box, text="浏览", command=self._pick_output_dir, width=8).grid(row=5, column=3, padx=6)

        ttk.Label(box, text="nmap 路径").grid(row=6, column=0, sticky="w", padx=6, pady=(4, 8))
        ttk.Entry(box, textvariable=self._var("nmap", cfg["nmap"]), width=56).grid(
            row=6, column=1, columnspan=2, sticky="we", padx=6, pady=(4, 8)
        )
        nmap_buttons = ttk.Frame(box)
        nmap_buttons.grid(row=6, column=3, padx=6, pady=(4, 8), sticky="w")
        ttk.Button(nmap_buttons, text="检测", command=self._detect_nmap, width=5).pack(side="left", padx=(0, 3))
        ttk.Button(nmap_buttons, text="浏览", command=self._pick_nmap, width=5).pack(side="left", padx=(0, 3))
        self.btn_download = ttk.Button(nmap_buttons, text="下载", command=self._download_nmap, width=5)
        self.btn_download.pack(side="left")

        box.columnconfigure(1, weight=1)

    def _build_actions(self) -> None:
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=10, pady=4)
        self.btn_start = ttk.Button(bar, text="开始扫描", command=self.start_scan)
        self.btn_start.pack(side="left")
        self.btn_stop = ttk.Button(bar, text="停止", command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=6)
        ttk.Button(bar, text="预览命令", command=self.preview_command).pack(side="left")
        ttk.Button(bar, text="离线重放 XML", command=self.replay_xml).pack(side="left", padx=6)
        ttk.Button(bar, text="打开输出目录", command=self.open_output).pack(side="left")
        self.status = ttk.Label(bar, text="就绪")
        self.status.pack(side="right")

    def _build_log(self) -> None:
        box = ttk.LabelFrame(self.root, text="运行日志")
        box.pack(fill="both", expand=True, padx=10, pady=4)
        self.log_text = tk.Text(box, height=16, wrap="none", state="disabled", font=("Consolas", 9))
        scroll = ttk.Scrollbar(box, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_schedule(self, cfg: dict) -> None:
        box = ttk.LabelFrame(self.root, text="每日定时扫描（Windows 计划任务）")
        box.pack(fill="x", padx=10, pady=(4, 10))
        ttk.Label(box, text="每天执行时间").pack(side="left", padx=(8, 4), pady=8)
        ttk.Entry(box, textvariable=self._var("schedule_time", cfg["schedule_time"]), width=8).pack(side="left")
        ttk.Label(box, text="（24 小时制，如 02:30）").pack(side="left", padx=(4, 12))
        ttk.Button(box, text="创建 / 更新任务", command=self.create_task).pack(side="left")
        ttk.Button(box, text="立即运行一次", command=self.run_task_now).pack(side="left", padx=6)
        ttk.Button(box, text="删除任务", command=self.delete_task).pack(side="left")
        ttk.Button(box, text="查询状态", command=self._refresh_task_state).pack(side="left", padx=6)
        self.task_state = ttk.Label(box, text="")
        self.task_state.pack(side="left", padx=10)

    # ---------------- 交互 ----------------
    def _pick_targets_file(self) -> None:
        path = filedialog.askopenfilename(title="选择目标文件", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if path:
            self.vars["targets_file"].set(path)  # type: ignore[union-attr]

    def _pick_output_dir(self) -> None:
        path = filedialog.askdirectory(title="选择输出目录")
        if path:
            self.vars["output_dir"].set(path)  # type: ignore[union-attr]

    def _pick_nmap(self) -> None:
        path = filedialog.askopenfilename(title="选择 nmap.exe", filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")])
        if path:
            self.vars["nmap"].set(path)  # type: ignore[union-attr]

    def _detect_nmap(self) -> None:
        """自动探测 nmap 并验证可执行，结果显示在日志区。"""
        path = detect_nmap()
        if not path:
            messagebox.showerror(
                "未找到 nmap",
                "未在 PATH、NMAP_PATH 环境变量和常见安装目录中找到 nmap。\n请点“浏览”手动选择 nmap.exe。",
            )
            return
        self.vars["nmap"].set(path)  # type: ignore[union-attr]
        version = "无法获取版本"
        try:
            result = subprocess.run(
                [path, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                creationflags=CREATE_NO_WINDOW,
            )
            lines = (result.stdout or "").splitlines()
            if lines:
                version = lines[0].strip()
        except (OSError, subprocess.SubprocessError) as exc:
            version = f"执行失败：{exc}"
        self.append_log(f"\n[nmap 检测] 路径：{path}\n[nmap 检测] 版本：{version}\n")

    def _download_nmap(self) -> None:
        target = nmap_install_dir()
        if not messagebox.askyesno(
            "下载并安装 nmap",
            "将从 nmap.org 官方地址下载 nmap 安装包（约 36 MB），\n"
            f"并静默安装到：\n{target}\n\n"
            "安装过程可能需要一到两分钟，期间请勿关闭窗口。\n\n是否继续？",
        ):
            return
        self.btn_download.configure(state="disabled")
        self.btn_start.configure(state="disabled")
        self.status.configure(text="正在下载 nmap…")
        self.append_log(f"\n[nmap 下载] 来源：{NMAP_SETUP_URL}\n[nmap 下载] 安装目录：{target}\n")
        threading.Thread(target=self._download_nmap_worker, args=(target,), daemon=True).start()

    def _download_nmap_worker(self, target: Path) -> None:
        installer = Path(os.environ.get("TEMP", str(BASE_DIR))) / "AssetScope-nmap-setup.exe"
        try:
            request = urllib.request.Request(NMAP_SETUP_URL, headers={"User-Agent": "AssetScope"})
            with urllib.request.urlopen(request, timeout=60) as response, open(installer, "wb") as handle:
                total = int(response.headers.get("Content-Length") or 0)
                done = 0
                step = max(total // 10, 1)
                next_mark = step
                while True:
                    chunk = response.read(256 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
                    done += len(chunk)
                    if done >= next_mark:
                        next_mark += step
                        if total:
                            self.log_queue.put(
                                f"[nmap 下载] {done * 100 // total}%  "
                                f"{done // 1048576} MB / {total // 1048576} MB\n"
                            )
                        else:
                            self.log_queue.put(f"[nmap 下载] 已下载 {done // 1048576} MB\n")
        except (OSError, urllib.error.URLError) as exc:
            self.log_queue.put(f"[nmap 下载] 下载失败：{exc}\n")
            self.log_queue.put(("nmap_ready", ""))
            return

        self.log_queue.put("[nmap 下载] 下载完成，开始静默安装…\n")
        target.mkdir(parents=True, exist_ok=True)
        try:
            # NSIS 安装包：/S 静默，/D=目录 必须放在最后且不能加引号
            subprocess.run(
                [str(installer), "/S", f"/D={target}"],
                timeout=900,
                creationflags=CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.log_queue.put(f"[nmap 下载] 安装过程异常：{exc}\n")

        found = ""
        for candidate in [target / "nmap.exe", *target.rglob("nmap.exe")]:
            if candidate.is_file():
                found = str(candidate)
                break
        if not found:
            found = detect_nmap()
        try:
            installer.unlink(missing_ok=True)
        except OSError:
            pass
        self.log_queue.put(("nmap_ready", found))

    def _apply_port_preset(self, _event=None) -> None:
        name = self.preset_var.get()
        if name in PORT_PRESETS:
            self.vars["ports"].set(PORT_PRESETS[name])  # type: ignore[union-attr]

    def _pick_ports_file(self) -> None:
        path = filedialog.askopenfilename(
            title="选择端口文件", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")]
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            messagebox.showerror("读取失败", str(exc))
            return
        ports = parse_port_lines(text)
        if not ports:
            messagebox.showwarning("没有可用端口", "文件里没有解析到 1-65535 范围内的端口。")
            return
        self.vars["ports"].set(format_ports(ports))  # type: ignore[union-attr]
        self.append_log(f"\n[端口导入] {path}：共 {len(ports)} 个端口\n")

    def current_config(self) -> dict:
        # 以默认值打底，保证未在界面出现的键（如 xml_file）也始终存在
        cfg = dict(DEFAULTS)
        for name, var in self.vars.items():
            cfg[name] = var.get()
        return cfg

    def append_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def preview_command(self) -> None:
        cfg = self.current_config()
        cmd = cli_command() + build_args(cfg)
        self.append_log("\n[预览] " + " ".join(cmd) + "\n")

    def replay_xml(self) -> None:
        path = filedialog.askopenfilename(title="选择 Nmap XML", filetypes=[("Nmap XML", "*.xml"), ("所有文件", "*.*")])
        if not path:
            return
        cfg = self.current_config()
        cfg["xml_file"] = path
        cfg["targets"] = ""
        cfg["targets_file"] = ""
        self.append_log(f"\n[离线重放] {path}\n")
        self._launch(cfg, save=False)

    def start_scan(self) -> None:
        cfg = self.current_config()
        if not (cfg["targets"].strip() or cfg["targets_file"].strip()):
            messagebox.showwarning("缺少目标", "请填写目标地址，或选择目标文件。")
            return
        nmap_path = cfg.get("nmap", "").strip()
        if nmap_path and not Path(nmap_path).is_file():
            found = detect_nmap()
            if found:
                self.vars["nmap"].set(found)  # type: ignore[union-attr]
                cfg["nmap"] = found
                self.append_log(f"\n[nmap] 指定路径不存在，已自动改用：{found}\n")
            else:
                messagebox.showerror(
                    "nmap 未找到",
                    f"指定的 nmap 路径不存在：\n{nmap_path}\n\n请点“检测”自动查找，或“浏览”手动选择。",
                )
                return
        if not cfg.get("xml_file"):
            args = build_args(cfg)
            if not any(a == "-allow" for a in args):
                if not messagebox.askyesno(
                    "未设置白名单",
                    "未填写 -allow 白名单，工具只会告警而不会拦截越界目标。\n是否继续？",
                ):
                    return
        save_config(cfg)
        self._launch(cfg, save=False)

    def _launch(self, cfg: dict, save: bool = True) -> None:
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("正在运行", "已有扫描任务在执行，请先停止。")
            return
        if save:
            save_config(cfg)
        cmd = cli_command() + build_args(cfg)
        self.append_log("\n" + "=" * 70 + "\n[命令] " + " ".join(cmd) + "\n")
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.status.configure(text="扫描中…")
        self.worker = threading.Thread(target=self._run_process, args=(cmd,), daemon=True)
        self.worker.start()

    def _run_process(self, cmd: list[str]) -> None:
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=child_env(),
                cwd=str(BASE_DIR),
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
            )
        except OSError as exc:
            self.log_queue.put(f"[错误] 无法启动扫描器：{exc}\n")
            self.log_queue.put(("done", -1))
            return
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.log_queue.put(line)
        code = self.proc.wait()
        self.log_queue.put(("done", code))

    def _finish(self, code: int) -> None:
        label = {0: "完成", 1: "参数或校验失败", 2: "未发现存活主机", 3: "命中风险阈值", -1: "启动失败"}.get(
            code, f"退出码 {code}"
        )
        self.status.configure(text=f"{label}（退出码 {code}）")
        self.append_log(f"\n[结束] 退出码 {code} —— {label}\n")
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.proc = None

    def stop_scan(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.append_log("\n[停止] 已请求终止扫描进程\n")

    def open_output(self) -> None:
        path = Path(self.current_config()["output_dir"])
        if not path.is_absolute():
            path = BASE_DIR / path
        if not path.exists():
            messagebox.showinfo("目录不存在", f"输出目录尚未生成：{path}")
            return
        subprocess.Popen(["explorer", str(path)], creationflags=CREATE_NO_WINDOW)

    # ---------------- 定时任务 ----------------
    def _task_xml(self, when: str) -> str:
        """生成任务计划 XML。

        直接调 schtasks /Create 无法设置几个关键选项，会导致“到了时间却没跑”：
        StartWhenAvailable 让错过的时间点自动补跑，DisallowStartIfOnBatteries
        允许电池供电时执行，WakeToRun 可从睡眠唤醒，WorkingDirectory 保证
        相对输出目录解析正确。
        """
        command = Path(sys.executable)
        arguments = "--auto"
        if not IS_FROZEN:
            arguments = f'"{Path(__file__).resolve()}" --auto'

        def esc(text: str) -> str:
            return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        start = f"{datetime.now():%Y-%m-%d}T{when}:00"
        return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AssetScope 每日资产暴露面巡检</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>{start}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>true</WakeToRun>
    <ExecutionTimeLimit>PT4H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{esc(str(command))}</Command>
      <Arguments>{esc(arguments)}</Arguments>
      <WorkingDirectory>{esc(str(BASE_DIR))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""

    def create_task(self) -> None:
        cfg = self.current_config()
        when = cfg["schedule_time"].strip()
        try:
            datetime.strptime(when, "%H:%M")
        except ValueError:
            messagebox.showerror("时间格式错误", "请使用 24 小时制时间，例如 02:30")
            return
        if not (cfg["targets"].strip() or cfg["targets_file"].strip() or cfg.get("xml_file")):
            messagebox.showwarning("缺少目标", "请先填写扫描目标，再创建定时任务，否则到点会因无目标而跳过。")
            return
        save_config(cfg)

        xml_path = Path(os.environ.get("TEMP", str(BASE_DIR))) / "AssetScope_task.xml"
        try:
            xml_path.write_text(self._task_xml(when), encoding="utf-16")
        except OSError as exc:
            messagebox.showerror("创建失败", f"无法写入任务定义文件：{exc}")
            return

        result = subprocess.run(
            ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml_path), "/F"],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            messagebox.showinfo(
                "已创建",
                f"每日 {when} 自动扫描任务已创建。\n"
                f"任务名：{TASK_NAME}\n\n"
                "已启用：错过时间点自动补跑、电池供电时也执行、可从睡眠唤醒。\n"
                "注意：任务在用户登录状态下运行；若到点电脑关机且未重启，则次日不再补跑当日。",
            )
        else:
            messagebox.showerror("创建失败", (result.stdout + result.stderr).strip())
        self._refresh_task_state()

    def run_task_now(self) -> None:
        result = subprocess.run(
            ["schtasks", "/Run", "/TN", TASK_NAME],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            self.append_log(f"\n[定时任务] 已触发一次后台扫描，结果在 {BASE_DIR}\\output 与 auto_logs\n")
            messagebox.showinfo("已触发", "已在后台触发一次扫描，约几十秒后可在 auto_logs 与 output 目录查看结果。")
        else:
            messagebox.showerror("触发失败", (result.stdout + result.stderr).strip())
        self._refresh_task_state()

    def delete_task(self) -> None:
        result = subprocess.run(
            ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            messagebox.showinfo("已删除", f"任务 {TASK_NAME} 已删除。")
        else:
            messagebox.showerror("删除失败", (result.stdout + result.stderr).strip())
        self._refresh_task_state()

    def _refresh_task_state(self) -> None:
        result = subprocess.run(
            ["schtasks", "/Query", "/TN", TASK_NAME, "/V", "/FO", "LIST"],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            self.task_state.configure(text="状态：未创建")
            return
        last_time = ""
        last_result = ""
        for line in result.stdout.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key in ("last run time", "上次运行时间"):
                last_time = value
            elif key in ("last result", "上次结果"):
                last_result = value
        detail = "状态：已启用"
        if last_time:
            detail += f"｜上次运行 {last_time}"
        if last_result:
            code = int(last_result) if last_result.isdigit() else -1
            if code in (0, 267008, 267009):
                detail += "｜结果 成功"
            else:
                detail += f"｜结果 0x{code:X}（可在 auto_logs 查看原因）"
        self.task_state.configure(text=detail)


def main() -> int:
    if "--auto" in sys.argv:
        return run_auto()
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
