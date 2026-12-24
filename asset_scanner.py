#!/usr/bin/env python3
"""AssetScope - 企业级网络资产发现与暴露面评估工具

基于 Nmap 完成主机发现、端口扫描、服务识别，并对资产暴露面进行风险
定级与收敛建议输出。设计目标：

* 合规：目标需落在授权白名单内，越界立即终止；
* 高效：分阶段扫描 + 主机分片 + 发包速率限制 + 版本探测强度可调；
* 低占用：流式解析 Nmap XML，单次只保留结构化摘要，不缓存原始文本；
* 可集成：结构化 JSON/CSV 台账、HTML 报告、退出码可用于 CI 门禁；
* 可运维：配置化风险规则（rules.json）、日志落盘、运行参数与耗时留痕。

仅用于已获授权的资产。用法示例：

    python asset_scanner.py -d 192.168.243.132 -s deep \
        -allow 192.168.243.0/24 -rate 800 -workers 8

    # 等价 nmap -sn：只探网段存活，不做端口扫描
    python asset_scanner.py -d 192.168.243.0/24 -discover-only \
        -allow 192.168.243.0/24

    # 目标从文件读取，每行一个
    python asset_scanner.py -r targets.txt -s quick -allow 192.168.243.0/24
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import html
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET

APP_NAME = "AssetScope"
APP_VERSION = "1.1.0"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DISCOVERY_BATCH_SIZE = 512  # 主机发现分片大小，避免目标列表超过 Windows 命令行长度上限
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}

# 扫描策略：兼顾速度与识别深度，便于按资产重要级别选择
PROFILES = {
    "quick": {
        "description": "快速巡检：Top100 端口 + 低强度版本识别",
        "top_ports": 100,
        "ports": None,
        "version_intensity": 2,
        "scripts": None,
        "host_timeout": 120,
    },
    "standard": {
        "description": "标准评估：Top1000 端口 + 版本识别 + 默认安全脚本",
        "top_ports": 1000,
        "ports": None,
        "version_intensity": 5,
        "scripts": "default and safe",
        "host_timeout": 600,
    },
    "deep": {
        "description": "深度评估：全端口 + 高强度版本识别 + 默认安全脚本",
        "top_ports": None,
        "ports": "1-65535",
        "version_intensity": 5,
        "scripts": "default and safe",
        "host_timeout": 1200,
    },
}

# 超时主机的降级重扫策略：去掉 NSE 脚本、降低版本探测强度，确保端口结果不被丢弃
FALLBACK_PROFILE = {
    "description": "超时降级重扫：保留端口范围，关闭 NSE 脚本",
    "version_intensity": 2,
    "scripts": None,
    "host_timeout": 300,
}


# --------------------------------------------------------------------------
# 数据模型
# --------------------------------------------------------------------------
@dataclass
class ServiceInfo:
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    ostype: str = ""
    cpe: list[str] = field(default_factory=list)

    @property
    def banner(self) -> str:
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts)


@dataclass
class PortInfo:
    portid: int
    protocol: str
    state: str
    service: ServiceInfo
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    remediation: str
    port: int | None = None
    evidence: str = ""


@dataclass
class Asset:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "info"
    timed_out: bool = False

    @property
    def open_ports(self) -> list[PortInfo]:
        return [p for p in self.ports if p.state == "open"]


# --------------------------------------------------------------------------
# 工具函数
# --------------------------------------------------------------------------
def setup_logging(log_file: Path, verbose: bool) -> logging.Logger:
    logger = logging.getLogger("assetscope")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(fmt)
    logger.addHandler(console)

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)
    return logger


def find_nmap(explicit: str | None) -> str | None:
    """按参数 → 环境变量 → PATH → 常见安装路径的顺序定位 nmap。"""
    candidates = [
        explicit,
        os.environ.get("NMAP_PATH"),
        shutil.which("nmap"),
        shutil.which("nmap.exe"),
        r"E:\nmap\nmap.exe",
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def get_nmap_version(nmap: str, logger: logging.Logger) -> str:
    """获取 Nmap 版本信息，失败时返回 unknown，避免阻塞主流程。"""
    try:
        proc = subprocess.run(
            [nmap, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("获取 Nmap 版本失败：%s", exc)
        return "unknown"
    lines = (proc.stdout or "").strip().splitlines()
    return lines[0] if lines else "unknown"


def detect_scan_type() -> str:
    """无特权环境使用 TCP 全连接扫描，Linux root 使用半连接扫描以降低开销。"""
    if os.name == "nt":
        return "-sT"
    try:
        if os.geteuid() == 0:  # type: ignore[attr-defined]
            return "-sS"
    except AttributeError:
        pass
    return "-sT"


def peak_memory_mb() -> float | None:
    """读取当前进程峰值内存（Windows），用于评估资源占用。"""
    if os.name != "nt":
        return None

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        ctypes.c_ulong,
    ]
    psapi.GetProcessMemoryInfo.restype = ctypes.c_bool
    if psapi.GetProcessMemoryInfo(
        kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    ):
        return round(counters.PeakWorkingSetSize / 1024 / 1024, 1)
    return None


def load_target_files(paths: list[str], logger: logging.Logger) -> list[str]:
    """从文本文件读取目标，每行一个 IP/CIDR/主机名，忽略空行与 # 注释行。"""
    lines: list[str] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            raise ValueError(f"目标文件不存在或不是文件：{raw_path}")
        data = path.read_bytes()
        text = None
        for encoding in ("utf-8-sig", "gbk"):
            try:
                text = data.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            text = data.decode("utf-8", "replace")
        count = 0
        for line in text.splitlines():
            item = line.strip()
            if not item or item.startswith("#"):
                continue
            lines.append(item)
            count += 1
        logger.info("目标文件 %s：读取 %d 个目标", raw_path, count)
    return lines


# 中文输入法下 IP 的点号、逗号往往是全角，直接解析会失败，这里统一规范化
_PUNCT_TRANSLATION = str.maketrans(
    {
        "。": ".",
        "．": ".",
        "｡": ".",
        "，": ",",
        "；": ";",
        "：": ":",
        "　": " ",
        "／": "/",
        "－": "-",
        "﹣": "-",
        "＃": "#",
    }
)


def normalize_text(text: str) -> str:
    """把全角标点规范化为半角，兼容中文输入法与从文档粘贴的内容。"""
    return text.translate(_PUNCT_TRANSLATION)


def parse_targets(raw_targets: list[str]) -> list[str]:
    """把 IP / CIDR / 主机名统一展开为待扫描目标列表，并限制规模、去重。"""
    targets: list[str] = []
    seen: set[str] = set()

    def add(target: str) -> None:
        if target not in seen:
            seen.add(target)
            targets.append(target)

    for raw_item in raw_targets:
        # 全角空格会在规范化后变成普通空格，这里逐个拆分，兼容“一行多个目标”
        for item in normalize_text(raw_item).split():
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError:
                add(item)  # 主机名先保留，稍后解析为 IP
                continue
            if network.num_addresses > 4096:
                raise ValueError(
                    f"目标 {item} 超过 4096 个地址，出于资源保护已拒绝；请拆分后分批次扫描"
                )
            if network.num_addresses == 1:
                add(str(network.network_address))
            else:
                for ip in network.hosts():
                    add(str(ip))
    return targets


def resolve_hostnames(targets: list[str]) -> tuple[list[str], list[str]]:
    """把主机名目标解析为 IP，确保授权校验与扫描都针对确定地址。"""
    resolved: list[str] = []
    unresolved: list[str] = []
    seen: set[str] = set()
    for target in targets:
        try:
            ipaddress.ip_address(target)
            candidates = [target]
        except ValueError:
            try:
                infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
            except socket.gaierror:
                unresolved.append(target)
                continue
            candidates = list(dict.fromkeys(str(info[4][0]) for info in infos))
            candidates.sort(key=lambda ip: ":" in ip)  # 优先 IPv4，兼容旧资产
        for ip in candidates:
            if ip not in seen:
                seen.add(ip)
                resolved.append(ip)
    return resolved, unresolved

# 白名单实现
def validate_authorization(targets: list[str], allow_list: list[str]) -> list[str]:
    """校验目标是否落在授权白名单内，返回越界目标。"""
    if not allow_list:
        return list(targets)

    allowed: list[ipaddress._BaseNetwork] = []
    for entry in allow_list:
        entry = normalize_text(entry).strip()
        if not entry:
            continue
        try:
            allowed.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ValueError(f"授权白名单条目无效：{entry}") from exc
    if not allowed:
        raise ValueError("授权白名单为空，请通过 -allow 指定合法网段")

    violations = []
    for target in targets:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            violations.append(target)  # 未解析的主机名一律拒绝
            continue
        if not any(address in net for net in allowed):
            violations.append(target)
    return violations


def chunked(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def run_nmap(nmap: str, args: list[str], timeout: int, logger: logging.Logger) -> tuple[int, bytes, float]:
    """执行一次 Nmap 调用，XML 直接走标准输出，避免落盘再读。"""
    cmd = [nmap, *args, "-oX", "-"]
    started = time.perf_counter()
    logger.debug("执行: %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        logger.error("Nmap 调用超时（%ss），已终止：%s", timeout, " ".join(cmd))
        return 124, b"", time.perf_counter() - started
    except OSError as exc:
        logger.error("Nmap 无法执行：%s（%s）", exc, nmap)
        return 127, b"", time.perf_counter() - started

    elapsed = time.perf_counter() - started
    if proc.returncode != 0:
        logger.warning(
            "Nmap 返回码 %s: %s", proc.returncode, proc.stderr.decode("utf-8", "replace")[:500]
        )
    return proc.returncode, proc.stdout, elapsed


# --------------------------------------------------------------------------
# 扫描阶段
# --------------------------------------------------------------------------
def build_discover_args(
    targets: list[str], rate: int, timing: int = 4, skip_dns: bool = False
) -> list[str]:
    """构造主机发现阶段的 Nmap 参数，便于 -dry-run 预演与实际执行共用。"""
    args = [
        "-sn",
        f"-T{timing}",
        "-PE",
        "-PS22,80,443,445,3389",
        "-PA80,443",
        "--max-retries",
        "2",
        "--host-timeout",
        "30s",
        "--max-rate",
        str(max(rate, 100)),
    ]
    if skip_dns:
        args.append("-n")
    args += targets
    return args


def discover_hosts(
    nmap: str,
    targets: list[str],
    rate: int,
    logger: logging.Logger,
    timing: int = 4,
    skip_dns: bool = False,
) -> tuple[list[Asset], float]:
    """阶段一：主机发现（等价 nmap -sn）。

    同网段时 Nmap 会自动优先使用 ARP 扫描（最快）；跨网段时使用
    ICMP Echo + 常见端口 TCP SYN/ACK 探针组合。目标按固定分片提交，
    避免大批量网段在 Windows 下超过命令行长度上限。
    """
    discovered: list[Asset] = []
    total_elapsed = 0.0
    batches = chunked(targets, DISCOVERY_BATCH_SIZE)

    for index, batch in enumerate(batches, start=1):
        args = build_discover_args(batch, rate, timing=timing, skip_dns=skip_dns)
        _code, xml, elapsed = run_nmap(nmap, args, timeout=1800, logger=logger)
        total_elapsed += elapsed
        if not xml:
            logger.error("主机发现分片 %d/%d 未获得有效结果", index, len(batches))
            continue
        try:
            discovered.extend(parse_scan_xml(xml))
        except ET.ParseError as exc:
            logger.error("主机发现分片 %d/%d 解析失败：%s", index, len(batches), exc)
        finally:
            del xml
        if len(batches) > 1:
            logger.info("主机发现分片 %d/%d 完成（%.1fs）", index, len(batches), elapsed)

    live_assets = merge_assets(discovered)
    logger.info(
        "阶段一 主机发现完成：%d 个目标中 %d 个存活，用时 %.1fs",
        len(targets),
        len(live_assets),
        total_elapsed,
    )
    return live_assets, total_elapsed


def build_scan_args(batch: list[str], profile: dict, opts: argparse.Namespace, scan_type: str) -> list[str]:
    """构造端口扫描与服务识别阶段的 Nmap 参数。"""
    args = [
        scan_type,
        "-Pn",
        f"-T{opts.timing}",
        "-sV",
        "--version-intensity",
        str(profile["version_intensity"]),
        "--max-rate",
        str(opts.rate),
        "--max-retries",
        "2",
        "--host-timeout",
        f"{profile['host_timeout']}s",
        "--max-hostgroup",
        str(opts.workers),
        "--min-hostgroup",
        str(min(opts.workers, len(batch))),
    ]
    if profile["ports"]:
        args += ["-p", profile["ports"]]
    else:
        args += ["--top-ports", str(profile["top_ports"])]
    if profile["scripts"]:
        args += ["--script", profile["scripts"], "--script-timeout", f"{opts.script_timeout}s"]
    if opts.os_detection:
        args += ["-O", "--osscan-limit"]
    if opts.no_dns:
        args += ["-n"]
    args += batch
    return args


def scan_hosts(
    nmap: str,
    hosts: list[str],
    profile: dict,
    opts: argparse.Namespace,
    logger: logging.Logger,
    output_dir: Path | None = None,
    file_prefix: str = "scan",
    label: str = "阶段二/三",
) -> tuple[list[Asset], float, int]:
    """阶段二/三：端口扫描 + 服务识别。

    每个分片完成后立即流式解析 XML 并写入磁盘，只保留结构化资产摘要，
    避免多分片原始 XML 在内存中累积。
    """
    scan_type = detect_scan_type()
    batches = chunked(hosts, opts.batch_size)
    assets: list[Asset] = []
    total_elapsed = 0.0
    calls = 0

    for index, batch in enumerate(batches, start=1):
        args = build_scan_args(batch, profile, opts, scan_type)
        logger.info("%s 扫描分片 %d/%d：%d 台主机", label, index, len(batches), len(batch))
        code, xml, elapsed = run_nmap(nmap, args, timeout=opts.timeout, logger=logger)
        calls += 1
        total_elapsed += elapsed
        if not xml:
            logger.error("分片 %d 未获得有效结果（返回码 %s）", index, code)
            continue
        if output_dir is not None:
            write_bytes_atomic(output_dir / f"{file_prefix}_{index}.xml", xml)
        try:
            batch_assets = parse_scan_xml(xml)
        except ET.ParseError as exc:
            logger.error("分片 %d 结果解析失败，已跳过：%s", index, exc)
            continue
        finally:
            del xml
        timed_out = sum(1 for a in batch_assets if a.timed_out)
        assets.extend(batch_assets)
        logger.info(
            "分片 %d 完成：存活主机 %d 台，其中超时 %d 台，用时 %.1fs",
            index,
            len(batch_assets),
            timed_out,
            elapsed,
        )

    merged = merge_assets(assets)
    logger.info(
        "%s 完成：%d 台主机，%d 次 Nmap 调用，累计用时 %.1fs",
        label,
        len(merged),
        calls,
        total_elapsed,
    )
    return merged, total_elapsed, calls

# 超时重扫
def rescan_timed_out(
    nmap: str,
    assets: list[Asset],
    profile: dict,
    opts: argparse.Namespace,
    logger: logging.Logger,
    output_dir: Path | None = None,
) -> tuple[list[Asset], float, int]:
    """对 Nmap 判定 timedout 的主机做降级重扫。

    Nmap 触发 --host-timeout 时会丢弃该主机的端口结果（XML 中 timedout="true"
    且端口为空），若直接采信就会把有端口的主机误报成“无开放端口”。
    这里关闭 NSE 脚本、降低版本探测强度重扫一次，把端口补回来。
    """
    timed_out = [a for a in assets if a.timed_out]
    if not timed_out:
        return assets, 0.0, 0

    hosts = [a.ip for a in timed_out]
    logger.warning(
        "检测到 %d 台主机扫描超时（Nmap 已丢弃其端口结果）：%s，开始降级重扫（关闭 NSE 脚本）",
        len(hosts),
        ", ".join(hosts[:10]),
    )
    fallback = dict(profile)
    fallback.update(FALLBACK_PROFILE)
    rescan_assets, elapsed, calls = scan_hosts(
        nmap,
        hosts,
        fallback,
        opts,
        logger,
        output_dir=output_dir,
        file_prefix="rescan",
        label="超时重扫",
    )
    merged = merge_assets([*assets, *rescan_assets])
    for asset in merged:
        if asset.open_ports:
            asset.timed_out = False
    filled = sum(1 for a in merged if a.ip in hosts and a.open_ports)
    logger.info("降级重扫完成：%d/%d 台主机成功补回端口结果", filled, len(hosts))
    return merged, elapsed, calls


# --------------------------------------------------------------------------
# 结果解析
# --------------------------------------------------------------------------
def parse_host_element(host: ET.Element) -> Asset | None:
    """把单个 Nmap <host> 节点转换为 Asset，支持 IPv4/IPv6。"""
    status = host.find("status")
    if status is None or status.get("state") != "up":
        return None

    ipv4, ipv6, mac, vendor = "", "", "", ""
    for address in host.findall("address"):
        addrtype = address.get("addrtype", "")
        if addrtype == "ipv4":
            ipv4 = address.get("addr", "")
        elif addrtype == "ipv6":
            ipv6 = address.get("addr", "")
        elif addrtype == "mac":
            mac = address.get("addr", "")
            vendor = address.get("vendor", "")
    ip = ipv4 or ipv6
    if not ip:
        return None

    hostname = ""
    hostnames = host.find("hostnames")
    if hostnames is not None:
        node = hostnames.find("hostname")
        if node is not None:
            hostname = node.get("name", "")

    os_guess = ""
    os_node = host.find("os")
    if os_node is not None:
        match = os_node.find("osmatch")
        if match is not None:
            os_guess = f"{match.get('name', '')} ({match.get('accuracy', '')}%)"

    ports: list[PortInfo] = []
    ports_node = host.find("ports")
    if ports_node is not None:
        for port in ports_node.findall("port"):
            state_node = port.find("state")
            if state_node is None:
                continue
            try:
                portid = int(port.get("portid", "0"))
            except ValueError:
                continue
            service_node = port.find("service")
            service = ServiceInfo()
            if service_node is not None:
                service = ServiceInfo(
                    name=service_node.get("name", ""),
                    product=service_node.get("product", ""),
                    version=service_node.get("version", ""),
                    extrainfo=service_node.get("extrainfo", ""),
                    tunnel=service_node.get("tunnel", ""),
                    ostype=service_node.get("ostype", ""),
                    cpe=[c.text or "" for c in service_node.findall("cpe")],
                )
            scripts = {
                s.get("id", ""): (s.get("output", "") or "").replace("\n", "; ")[:300]
                for s in port.findall("script")
            }
            ports.append(
                PortInfo(
                    portid=portid,
                    protocol=port.get("protocol", "tcp"),
                    state=state_node.get("state", ""),
                    service=service,
                    scripts=scripts,
                )
            )
    ports.sort(key=lambda p: (p.protocol, p.portid))

    return Asset(
        ip=ip,
        hostname=hostname,
        mac=mac,
        vendor=vendor,
        os_guess=os_guess,
        ports=ports,
        timed_out=host.get("timedout") == "true",
    )

# 流式解析内存释放
def parse_scan_xml(xml: bytes) -> list[Asset]:
    """流式解析单个 Nmap XML 文档，提取每个 host 后立即释放节点。"""
    assets: list[Asset] = []
    context = ET.iterparse(io.BytesIO(xml), events=("end",))
    for _, elem in context:
        if elem.tag != "host":
            continue
        asset = parse_host_element(elem)
        if asset is not None:
            assets.append(asset)
        elem.clear()
    return assets


def merge_assets(assets: list[Asset]) -> list[Asset]:
    """合并同一 IP 的重复资产（重叠目标/多分片），并合并端口信息。"""
    merged: dict[str, Asset] = {}
    order: list[str] = []
    for asset in assets:
        existing = merged.get(asset.ip)
        if existing is None:
            merged[asset.ip] = asset
            order.append(asset.ip)
            continue
        existing.hostname = existing.hostname or asset.hostname
        existing.mac = existing.mac or asset.mac
        existing.vendor = existing.vendor or asset.vendor
        existing.os_guess = existing.os_guess or asset.os_guess
        seen = {(p.portid, p.protocol) for p in existing.ports}
        for port in asset.ports:
            if (port.portid, port.protocol) not in seen:
                existing.ports.append(port)
                seen.add((port.portid, port.protocol))
        existing.ports.sort(key=lambda p: (p.protocol, p.portid))
        # 任一次扫描拿到端口结果，就说明该资产并非“无响应”，清除超时标记
        if existing.ports and not asset.timed_out:
            existing.timed_out = False
    return [merged[ip] for ip in order]


# --------------------------------------------------------------------------
# 风险规则引擎
# --------------------------------------------------------------------------
def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def load_rules(path: Path) -> tuple[list[dict], dict[str, int]]:
    """加载并校验风险规则库，尽早暴露配置错误而不是在扫描中途崩溃。"""
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"规则文件读取失败：{exc}") from exc

    weights = config.get("severity_weights")
    rules = config.get("rules")
    if not isinstance(weights, dict) or not isinstance(rules, list):
        raise ValueError("规则文件缺少 severity_weights 或 rules")

    missing_weights = [level for level in SEVERITY_ORDER if level not in weights]
    if missing_weights:
        raise ValueError(f"severity_weights 缺少等级：{', '.join(missing_weights)}")

    required = ("id", "severity", "title", "description", "remediation")
    seen_ids: set[str] = set()
    for index, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            raise ValueError(f"第 {index} 条规则不是对象")
        missing = [key for key in required if not rule.get(key)]
        if missing:
            raise ValueError(f"第 {index} 条规则缺少字段：{', '.join(missing)}")
        if rule["severity"] not in SEVERITY_ORDER:
            raise ValueError(f"规则 {rule['id']} 的严重度无效：{rule['severity']}")
        if rule["id"] in seen_ids:
            raise ValueError(f"规则 ID 重复：{rule['id']}")
        seen_ids.add(rule["id"])
        for port in _as_list(rule.get("port", [])):
            try:
                int(port)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"规则 {rule['id']} 的端口无效：{port}") from exc
        for key in ("service", "product_regex", "version_regex", "script_regex"):
            if key in rule:
                try:
                    re.compile(rule[key])
                except (re.error, TypeError) as exc:
                    raise ValueError(f"规则 {rule['id']} 的 {key} 正则无效：{exc}") from exc
    return rules, weights


def rule_matches_port(rule: dict, port: PortInfo) -> bool:
    if "port" in rule and port.portid not in [int(p) for p in _as_list(rule["port"])]:
        return False
    if "service" in rule and not re.search(rule["service"], port.service.name or "", re.I):
        return False
    if "product_regex" in rule and not re.search(rule["product_regex"], port.service.product or "", re.I):
        return False
    if "version_regex" in rule and not re.search(rule["version_regex"], port.service.version or "", re.I):
        return False
    if "script_id" in rule:
        if rule["script_id"] not in port.scripts:
            return False
        value = port.scripts[rule["script_id"]]
        if rule.get("script_regex") and not re.search(rule["script_regex"], value, re.I):
            return False
    return True

# 风险评估方法
def evaluate_assets(assets: list[Asset], rules: list[dict], weights: dict[str, int]) -> None:
    for asset in assets:
        findings: list[Finding] = []
        seen: set[tuple[str, int | None]] = set()

        for rule in rules:
            has_condition = any(
                k in rule for k in ("port", "service", "product_regex", "version_regex", "script_id")
            )
            if has_condition:
                for port in asset.open_ports:
                    if not rule_matches_port(rule, port):
                        continue
                    key = (rule["id"], port.portid)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule_id=rule["id"],
                            severity=rule["severity"],
                            title=rule["title"],
                            description=rule["description"],
                            remediation=rule["remediation"],
                            port=port.portid,
                            evidence=f"{port.protocol}/{port.portid} {port.service.name} "
                            f"{port.service.banner}".strip(),
                        )
                    )
            elif asset.open_ports:
                key = (rule["id"], None)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        title=rule["title"],
                        description=rule["description"],
                        remediation=rule["remediation"],
                        evidence=f"开放端口 {len(asset.open_ports)} 个",
                    )
                )

        findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.port or 0))
        asset.findings = findings
        asset.risk_score = min(100, sum(weights.get(f.severity, 0) for f in findings))
        if asset.risk_score >= 60:
            asset.risk_level = "critical"
        elif asset.risk_score >= 40:
            asset.risk_level = "high"
        elif asset.risk_score >= 20:
            asset.risk_level = "medium"
        elif asset.risk_score > 0:
            asset.risk_level = "low"
        else:
            asset.risk_level = "info"


# --------------------------------------------------------------------------
# 结果输出
# --------------------------------------------------------------------------
def asset_to_dict(asset: Asset) -> dict:
    return {
        "ip": asset.ip,
        "hostname": asset.hostname,
        "mac": asset.mac,
        "vendor": asset.vendor,
        "os_guess": asset.os_guess,
        "risk_score": asset.risk_score,
        "risk_level": asset.risk_level,
        "timed_out": asset.timed_out,
        "ports": [
            {
                "port": p.portid,
                "protocol": p.protocol,
                "state": p.state,
                "service": p.service.name,
                "product": p.service.product,
                "version": p.service.version,
                "extrainfo": p.service.extrainfo,
                "cpe": p.service.cpe,
                "scripts": p.scripts,
            }
            for p in asset.ports
            if p.state == "open"
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "remediation": f.remediation,
                "port": f.port,
                "evidence": f.evidence,
            }
            for f in asset.findings
        ],
    }


def write_text_atomic(path: Path, text: str, encoding: str = "utf-8") -> None:
    """先写临时文件再原子替换，避免中断时留下半截结果文件。"""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding=encoding)
    os.replace(tmp, path)


def write_bytes_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def write_json(path: Path, payload: dict) -> None:
    write_text_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2))


def csv_safe(value: object) -> str:
    """防止表格公式注入：以 = + - @ 等开头的单元格加前缀单引号。"""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def write_csv(path: Path, assets: list[Asset]) -> None:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["IP", "主机名", "MAC", "操作系统", "端口", "协议", "服务", "产品", "版本", "风险分", "风险等级"])
    for asset in assets:
        if not asset.open_ports:
            writer.writerow(
                [
                    csv_safe(asset.ip),
                    csv_safe(asset.hostname),
                    csv_safe(asset.mac),
                    csv_safe(asset.os_guess),
                    "",
                    "",
                    "",
                    "",
                    "",
                    asset.risk_score,
                    csv_safe(asset.risk_level),
                ]
            )
            continue
        for port in asset.open_ports:
            writer.writerow(
                [
                    csv_safe(asset.ip),
                    csv_safe(asset.hostname),
                    csv_safe(asset.mac),
                    csv_safe(asset.os_guess),
                    port.portid,
                    csv_safe(port.protocol),
                    csv_safe(port.service.name),
                    csv_safe(port.service.product),
                    csv_safe(port.service.version),
                    asset.risk_score,
                    csv_safe(asset.risk_level),
                ]
            )
    write_text_atomic(path, buffer.getvalue(), encoding="utf-8-sig")


def build_summary(assets: list[Asset]) -> dict:
    severity_count = {level: 0 for level in SEVERITY_ORDER}
    for asset in assets:
        for finding in asset.findings:
            severity_count[finding.severity] += 1
    return {
        "assets": len(assets),
        "open_ports": sum(len(a.open_ports) for a in assets),
        "findings": sum(len(a.findings) for a in assets),
        "severity": severity_count,
        "risk_levels": {
            level: sum(1 for a in assets if a.risk_level == level) for level in SEVERITY_ORDER
        },
        "max_risk": max((a.risk_score for a in assets), default=0),
    }


def render_html(assets: list[Asset], summary: dict, meta: dict) -> str:
    badge_colors = {
        "critical": "#b42318",
        "high": "#d92d20",
        "medium": "#dc6803",
        "low": "#175cd3",
        "info": "#475467",
    }

    def badge(level: str) -> str:
        return (
            f'<span class="badge" style="background:{badge_colors.get(level, "#475467")}">'
            f"{html.escape(SEVERITY_LABEL.get(level, level))}</span>"
        )

    rows_assets = []
    for asset in sorted(assets, key=lambda a: -a.risk_score):
        note = "扫描超时，结果可能不完整" if asset.timed_out else "-"
        rows_assets.append(
            f"<tr><td>{html.escape(asset.ip)}</td><td>{html.escape(asset.hostname or '-')}</td>"
            f"<td>{html.escape(asset.os_guess or '-')}</td><td>{len(asset.open_ports)}</td>"
            f"<td>{asset.risk_score}</td><td>{badge(asset.risk_level)}</td>"
            f"<td class='muted'>{note}</td></tr>"
        )

    def scripts_brief(port: PortInfo) -> str:
        if not port.scripts:
            return "-"
        text = "; ".join(f"{sid}: {output}" for sid, output in port.scripts.items() if output)
        if not text:
            return "-"
        return text[:120] + ("…" if len(text) > 120 else "")

    detail_blocks = []
    for asset in sorted(assets, key=lambda a: -a.risk_score):
        port_rows = "".join(
            f"<tr><td>{p.portid}/{html.escape(p.protocol)}</td><td>{html.escape(p.service.name or '-')}</td>"
            f"<td>{html.escape(p.service.product or '-')}</td>"
            f"<td>{html.escape(p.service.version or '-')}</td>"
            f"<td class='mono'>{html.escape(scripts_brief(p))}</td></tr>"
            for p in asset.open_ports
        )
        empty_row = '<tr><td colspan="5">无开放端口</td></tr>'
        detail_blocks.append(
            f"<h3>{html.escape(asset.ip)} <span class='muted'>{html.escape(asset.hostname)}</span> {badge(asset.risk_level)}"
            f" 风险分 {asset.risk_score}</h3>"
            f"<table><thead><tr><th>端口/协议</th><th>服务</th><th>产品</th><th>版本</th><th>NSE 脚本依据</th></tr></thead>"
            f"<tbody>{port_rows or empty_row}</tbody></table>"
        )

    findings_flat = [
        (asset, finding)
        for asset in sorted(assets, key=lambda a: -a.risk_score)
        for finding in asset.findings
    ]
    findings_flat.sort(key=lambda item: (-SEVERITY_ORDER[item[1].severity], -item[0].risk_score))
    finding_rows = []
    for asset, finding in findings_flat:
        finding_rows.append(
            f"<tr><td>{badge(finding.severity)}</td><td>{html.escape(finding.rule_id)}</td>"
            f"<td>{html.escape(asset.ip)}{':' + str(finding.port) if finding.port else ''}</td>"
            f"<td>{html.escape(finding.title)}</td><td>{html.escape(finding.evidence)}</td>"
            f"<td>{html.escape(finding.remediation)}</td></tr>"
        )

    scan_note = (
        "已跳过（-discover-only 仅做主机发现）"
        if meta.get("discover_only")
        else f"{meta['nmap_calls']} 次 Nmap 调用，{meta['batch_size']} 台/分片"
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{APP_NAME} 资产暴露面评估报告</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: "Microsoft YaHei", "Segoe UI", sans-serif; color: #101828; margin: 0; padding: 32px; background: #fff; }}
  h1 {{ font-size: 24px; margin: 0 0 8px; }}
  h2 {{ font-size: 18px; margin: 32px 0 12px; border-left: 4px solid #1570ef; padding-left: 10px; }}
  h3 {{ font-size: 15px; margin: 20px 0 8px; }}
  .muted {{ color: #667085; font-weight: normal; font-size: 13px; }}
  .meta {{ color: #475467; font-size: 13px; line-height: 1.8; }}
  .cards {{ display: flex; gap: 12px; margin: 18px 0; }}
  .card {{ flex: 1; border: 1px solid #e4e7ec; border-radius: 8px; padding: 14px 16px; }}
  .card .num {{ font-size: 26px; font-weight: 700; }}
  .card .label {{ color: #667085; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 13px; }}
  th, td {{ border: 1px solid #e4e7ec; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f9fafb; font-weight: 600; }}
  .badge {{ color: #fff; border-radius: 4px; padding: 1px 8px; font-size: 12px; white-space: nowrap; }}
  .mono {{ font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; }}
  @media print {{ body {{ padding: 12px; }} h2 {{ page-break-after: avoid; }} table {{ page-break-inside: auto; }} }}
</style>
</head>
<body>
<h1>{APP_NAME} 网络资产发现与暴露面评估报告</h1>
<div class="meta">
扫描目标：{html.escape(meta['targets'])}<br>
扫描策略：{html.escape(meta['profile'])}　|　开始时间：{html.escape(meta['started_at'])}　|　总耗时：{meta['elapsed']}s<br>
授权声明：{html.escape(meta['authorization'])}　|　工具版本：{APP_NAME} {APP_VERSION} / {html.escape(meta['nmap_version'])}<br>
规则库：{meta.get('rules_count', 0)} 条　|　风险分布：严重 {summary['severity']['critical']} / 高危 {summary['severity']['high']} / 中危 {summary['severity']['medium']} / 低危 {summary['severity']['low']} / 提示 {summary['severity']['info']}
</div>

<div class="cards">
  <div class="card"><div class="num">{summary['assets']}</div><div class="label">存活资产</div></div>
  <div class="card"><div class="num">{summary['open_ports']}</div><div class="label">开放端口</div></div>
  <div class="card"><div class="num">{summary['findings']}</div><div class="label">风险项</div></div>
  <div class="card"><div class="num">{summary['severity']['critical'] + summary['severity']['high']}</div><div class="label">严重/高危</div></div>
</div>

<h2>一、资产总览</h2>
<table><thead><tr><th>IP 地址</th><th>主机名</th><th>操作系统推断</th><th>开放端口</th><th>风险分</th><th>风险等级</th><th>备注</th></tr></thead>
<tbody>{''.join(rows_assets)}</tbody></table>

<h2>二、端口与服务识别</h2>
{''.join(detail_blocks)}

<h2>三、风险项与修复建议</h2>
<table><thead><tr><th>等级</th><th>规则</th><th>资产:端口</th><th>风险描述</th><th>识别依据</th><th>收敛建议</th></tr></thead>
<tbody>{''.join(finding_rows) or '<tr><td colspan="6">未命中风险规则</td></tr>'}</tbody></table>

<h2>四、扫描效率与资源占用</h2>
<table><thead><tr><th>阶段</th><th>耗时(s)</th><th>说明</th></tr></thead><tbody>
<tr><td>主机发现</td><td>{meta['discover_elapsed']}</td><td>-sn，-T{meta['timing']}，ICMP + TCP/UDP 探针组合（同网段自动 ARP 扫描）</td></tr>
<tr><td>端口扫描与服务识别</td><td>{meta['scan_elapsed']}</td><td>{scan_note}</td></tr>
<tr><td>总耗时</td><td>{meta['elapsed']}</td><td>发包速率上限 {meta['rate']} pps，时序 -T{meta['timing']}，版本探测强度 {meta['intensity']}</td></tr>
<tr><td>本进程峰值内存</td><td>{meta['peak_memory']}</td><td>流式解析，内存占用与目标数量近似线性</td></tr>
</tbody></table>
</body>
</html>"""


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"需要正整数：{value}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError(f"需要正整数：{value}")
    return number


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME} {APP_VERSION} - 企业级网络资产发现与暴露面评估工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
        epilog="示例：python asset_scanner.py -d 192.168.243.132 -s deep -allow 192.168.243.0/24\n"
        "      python asset_scanner.py -r targets.txt -s quick -allow 192.168.243.0/24 -o output",
    )
    parser.add_argument("-d", dest="targets", nargs="*", metavar="TARGET", help="目标 IP / CIDR / 主机名，可多个")
    parser.add_argument(
        "-r",
        dest="targets_file",
        action="append",
        default=[],
        metavar="FILE",
        help="从文本文件读取目标，每行一个 IP/CIDR/主机名，空行和 # 注释行会被忽略，可多次指定",
    )
    parser.add_argument("-s", dest="profile", choices=list(PROFILES), default="standard", help="扫描策略：quick / standard / deep")
    parser.add_argument("-p", dest="ports", metavar="PORTS", help="自定义端口范围，如 1-1024,3306,6379")
    parser.add_argument("-allow", dest="allow", action="append", default=[], metavar="CIDR", help="授权白名单网段，可多次指定")
    parser.add_argument("-rate", dest="rate", type=positive_int, default=800, help="发包速率上限（pps），默认 800")
    parser.add_argument("-timing", dest="timing", type=int, choices=[3, 4, 5], default=4, help="Nmap 时序模板，默认 4")
    parser.add_argument("-workers", dest="workers", type=positive_int, default=8, help="并发扫描主机数，默认 8")
    parser.add_argument("-batch", dest="batch_size", type=positive_int, default=64, help="每批提交的主机数，默认 64")
    parser.add_argument("-timeout", dest="timeout", type=positive_int, default=1800, help="单次 Nmap 调用超时秒数，默认 1800")
    parser.add_argument("-os", dest="os_detection", action="store_true", help="启用操作系统识别（需要管理员权限）")
    parser.add_argument("-script-timeout", dest="script_timeout", type=positive_int, default=60, help="单个 NSE 脚本超时秒数，默认 60，避免慢脚本拖垮整台主机的扫描")
    parser.add_argument("-nmap", dest="nmap", metavar="PATH", help="nmap 可执行文件路径")
    parser.add_argument("-rules", dest="rules", default=str(Path(__file__).with_name("rules.json")), metavar="FILE", help="风险规则文件")
    parser.add_argument("-o", dest="output_dir", default="output", metavar="DIR", help="结果输出目录，默认 output")
    parser.add_argument("-fail-on", dest="fail_on", choices=["critical", "high", "medium"], help="命中该等级及以上时以退出码 3 结束，便于 CI 门禁")
    parser.add_argument("-no-discovery", dest="no_discovery", action="store_true", help="跳过主机发现，直接扫描目标")
    parser.add_argument(
        "-discover-only",
        dest="discover_only",
        action="store_true",
        help="仅执行主机发现（等价 nmap -sn），只探网段存活，不做端口扫描与服务识别",
    )
    parser.add_argument("-no-dns", dest="no_dns", action="store_true", help="Nmap 加 -n，跳过反向 DNS 解析以进一步提速")
    parser.add_argument(
        "-x",
        dest="xml_files",
        action="append",
        default=[],
        metavar="XML",
        help="离线重放：直接解析已有 Nmap XML（如 scan_1.xml）重新评估并生成报告，不发起任何扫描，可多次指定",
    )
    parser.add_argument("-dry-run", dest="dry_run", action="store_true", help="仅校验参数与规则并打印将执行的 Nmap 命令，不发起探测")
    parser.add_argument("-v", dest="verbose", action="store_true", help="输出调试日志")
    return parser.parse_args(argv)


def load_scan_xml_files(paths: list[str], logger: logging.Logger) -> list[Asset]:
    """读取已有 Nmap XML 并解析为资产列表，用于离线重放。"""
    assets: list[Asset] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            raise ValueError(f"XML 文件不存在或不是文件：{raw_path}")
        data = path.read_bytes()
        try:
            batch = parse_scan_xml(data)
        except ET.ParseError as exc:
            raise ValueError(f"XML 解析失败：{raw_path}（{exc}）") from exc
        logger.info("离线 XML %s：解析出 %d 台主机", raw_path, len(batch))
        assets.extend(batch)
    return assets


def run_offline(
    opts: argparse.Namespace,
    logger: logging.Logger,
    output_dir: Path,
    started_at: datetime,
) -> int:
    """离线重放：不调用 Nmap，直接基于已有 XML 重新做风险评估与结果输出。

    用途是复核历史结论：规则库调整后可以拿同一份 scan_N.xml 重算风险分，
    因为输入固定，两次结果可直接逐项对比。
    """
    if opts.targets or opts.targets_file:
        logger.error("-x 离线重放不能与 -d / -r 同时使用")
        return 1

    rules_path = Path(opts.rules)
    if not rules_path.exists():
        logger.error("风险规则文件不存在：%s", rules_path)
        return 1
    try:
        rules, weights = load_rules(rules_path)
        assets = load_scan_xml_files(opts.xml_files, logger)
    except ValueError as exc:
        logger.error("%s", exc)
        return 1

    assets = merge_assets(assets)
    evaluate_assets(assets, rules, weights)
    summary = build_summary(assets)
    timeout_hosts = [a for a in assets if a.timed_out]

    meta = {
        "targets": "离线 XML: " + ", ".join(opts.xml_files),
        "targets_loaded": len(assets),
        "profile": f"离线重放（不调用 Nmap，按当前规则重新评估，规则 {len(rules)} 条）",
        "authorization": "离线模式，无任何发包",
        "started_at": started_at.strftime("%Y-%m-%d %H:%M:%S"),
        "discover_elapsed": "0.0",
        "scan_elapsed": "0.0",
        "elapsed": f"{(datetime.now() - started_at).total_seconds():.1f}",
        "nmap_calls": 0,
        "batch_size": opts.batch_size,
        "rate": opts.rate,
        "timing": opts.timing,
        "intensity": PROFILES[opts.profile]["version_intensity"],
        "rules_count": len(rules),
        "discover_only": False,
        "no_dns": opts.no_dns,
        "script_timeout": opts.script_timeout,
        "timeout_hosts": [a.ip for a in timeout_hosts],
        "offline": True,
        "source_xml": list(opts.xml_files),
        "peak_memory": f"{peak_memory_mb()} MB",
        "nmap_version": "未调用（离线重放）",
    }
    payload = {
        "tool": {"name": APP_NAME, "version": APP_VERSION, "nmap": "offline"},
        "meta": meta,
        "summary": summary,
        "assets": [asset_to_dict(a) for a in assets],
    }
    write_json(output_dir / "assets.json", payload)
    write_json(output_dir / "summary.json", summary)
    write_csv(output_dir / "assets.csv", assets)
    write_text_atomic(output_dir / "report.html", render_html(assets, summary, meta))

    logger.info(
        "离线重放完成：资产 %d，开放端口 %d，风险项 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d）",
        summary["assets"],
        summary["open_ports"],
        summary["findings"],
        summary["severity"]["critical"],
        summary["severity"]["high"],
        summary["severity"]["medium"],
        summary["severity"]["low"],
    )
    for asset in sorted(assets, key=lambda a: -a.risk_score):
        logger.info(
            "  %-16s 风险分 %3d [%s] 开放端口 %s%s",
            asset.ip,
            asset.risk_score,
            SEVERITY_LABEL[asset.risk_level],
            ", ".join(str(p.portid) for p in asset.open_ports) or "-",
            "  ← 原始扫描已超时，结果可能不完整" if asset.timed_out else "",
        )
    try:
        shown_dir = output_dir.relative_to(Path.cwd())
    except ValueError:
        shown_dir = output_dir
    logger.info("结果目录：%s", shown_dir)

    if not assets:
        return 2
    if opts.fail_on:
        threshold = SEVERITY_ORDER[opts.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for a in assets for f in a.findings):
            logger.warning("命中 -fail-on %s 阈值，退出码 3", opts.fail_on)
            return 3
    return 0


def configure_stdio() -> None:
    """打包为 exe 后显式指定标准输出编码。

    输出被重定向（管道、GUI 调用）时，PyInstaller 会按系统本地编码（中文
    Windows 为 GBK）写 stdout，调用方若按 UTF-8 解码就会乱码。这里统一：
    调用方通过 PYTHONIOENCODING 声明编码时优先采用；否则按控制台活动代码页
    选择，保证在 GBK 传统控制台和 UTF-8 终端下都能正常显示。源码运行时不干预。
    """
    if not getattr(sys, "frozen", False):
        return
    encoding = os.environ.get("PYTHONIOENCODING", "").split(":")[0].strip().lower()
    if not encoding:
        try:
            codepage = ctypes.windll.kernel32.GetConsoleOutputCP()
        except (AttributeError, OSError):
            return
        encoding = {65001: "utf-8", 936: "gbk", 950: "big5", 932: "shift_jis"}.get(codepage, "")
    if not encoding:
        return
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None or not hasattr(stream, "buffer"):
            continue
        try:
            setattr(
                sys,
                name,
                io.TextIOWrapper(stream.buffer, encoding=encoding, errors="replace", line_buffering=True),
            )
        except (OSError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    opts = parse_args(argv)
    started_at = datetime.now()

    output_dir = Path(opts.output_dir).resolve() / started_at.strftime("%Y%m%d_%H%M%S")
    (output_dir / "logs").mkdir(parents=True, exist_ok=True)
    logger = setup_logging(output_dir / "logs" / "assetscope.log", opts.verbose)
    logger.info("%s %s 启动", APP_NAME, APP_VERSION)

    if opts.xml_files:
        logger.info("离线重放模式（-x）：不调用 Nmap，仅重新解析已有 XML")
        return run_offline(opts, logger, output_dir, started_at)

    nmap = find_nmap(opts.nmap)
    if not nmap and opts.dry_run:
        nmap = opts.nmap or "nmap"
        logger.warning("未找到 nmap，-dry-run 仅打印命令")
    if not nmap:
        logger.error("未找到 nmap，请通过 -nmap 指定路径或加入 PATH")
        return 1
    logger.info("使用 Nmap：%s", nmap)

    if not opts.targets and not opts.targets_file:
        logger.error("未提供目标：请通过 -d 指定目标，或用 -r 指定目标文件")
        return 1
    try:
        file_targets = load_target_files(opts.targets_file, logger)
        targets = parse_targets([*opts.targets, *file_targets])
        targets, unresolved = resolve_hostnames(targets)
    except ValueError as exc:
        logger.error("目标解析失败：%s", exc)
        return 1
    if unresolved:
        logger.error("以下主机名无法解析，已终止：%s", ", ".join(unresolved))
        return 1
    if not targets:
        logger.error("未提供有效目标")
        return 1

    try:
        violations = validate_authorization(targets, opts.allow)
    except ValueError as exc:
        logger.error("%s", exc)
        return 1
    if opts.allow and violations:
        logger.error("以下目标不在授权白名单内，已终止：%s", ", ".join(violations[:10]))
        return 1
    if not opts.allow:
        logger.warning("未提供 -allow 白名单，跳过目标边界校验（不建议在生产环境使用）")

    profile = dict(PROFILES[opts.profile])
    if opts.ports:
        profile["ports"] = normalize_text(opts.ports)
        profile["top_ports"] = None

    rules_path = Path(opts.rules)
    if not rules_path.exists():
        logger.error("风险规则文件不存在：%s", rules_path)
        return 1
    try:
        rules, weights = load_rules(rules_path)
    except ValueError as exc:
        logger.error("风险规则加载失败：%s", exc)
        return 1

    if opts.discover_only and opts.no_discovery:
        logger.error("-discover-only 与 -no-discovery 不能同时使用")
        return 1

    if opts.dry_run:
        logger.info("预演模式（-dry-run）：仅输出将执行的 Nmap 命令，不发起任何探测")
        skip_dns = opts.no_dns or not opts.discover_only
        if not opts.no_discovery:
            for index, batch in enumerate(chunked(targets, DISCOVERY_BATCH_SIZE), start=1):
                logger.info(
                    "主机发现分片 %d：%s %s",
                    index,
                    nmap,
                    " ".join(build_discover_args(batch, opts.rate, opts.timing, skip_dns)),
                )
        if not opts.discover_only:
            scan_type = detect_scan_type()
            batches = chunked(targets, opts.batch_size)
            for index, batch in enumerate(batches, start=1):
                logger.info(
                    "扫描分片 %d/%d：%s %s",
                    index,
                    len(batches),
                    nmap,
                    " ".join(build_scan_args(batch, profile, opts, scan_type)),
                )
        return 0

    nmap_version = get_nmap_version(nmap, logger)
    logger.info(
        "目标数量：%d，策略：%s（%s），风险规则：%d 条",
        len(targets),
        opts.profile,
        profile["description"],
        len(rules),
    )

    # 阶段一：主机发现（-sn）
    assets: list[Asset] = []
    discovered: list[Asset] = []
    discover_elapsed = 0.0
    scan_elapsed = 0.0
    nmap_calls = 0
    if opts.no_discovery:
        live_hosts = targets
        logger.info("已跳过主机发现，直接扫描 %d 个目标", len(live_hosts))
    else:
        # 后续还要做端口扫描时，发现阶段无需反向 DNS（扫描阶段仍会解析主机名）
        skip_dns = opts.no_dns or not opts.discover_only
        discovered, discover_elapsed = discover_hosts(
            nmap, targets, opts.rate, logger, timing=opts.timing, skip_dns=skip_dns
        )
        live_hosts = [a.ip for a in discovered]
        write_text_atomic(output_dir / "discovery.txt", "\n".join(live_hosts))

    if opts.discover_only:
        assets = discovered
        logger.info("仅主机发现模式（-discover-only）：跳过端口扫描与服务识别")
    elif not live_hosts:
        logger.warning("未发现存活主机，流程结束")
    else:
        # 阶段二/三：端口扫描 + 服务识别（分片流式解析）
        assets, scan_elapsed, nmap_calls = scan_hosts(
            nmap, live_hosts, profile, opts, logger, output_dir=output_dir
        )
        # Nmap 触发 host-timeout 时会丢弃该主机端口结果，这里自动降级重扫补回
        assets, rescan_elapsed, rescan_calls = rescan_timed_out(
            nmap, assets, profile, opts, logger, output_dir=output_dir
        )
        scan_elapsed += rescan_elapsed
        nmap_calls += rescan_calls

    evaluate_assets(assets, rules, weights)
    summary = build_summary(assets)
    timeout_hosts = [a for a in assets if a.timed_out]

    target_sources = list(opts.targets)
    if opts.targets_file:
        target_sources.append("文件:" + ",".join(opts.targets_file))
    meta = {
        "targets": ", ".join(target_sources),
        "targets_loaded": len(targets),
        "profile": f"{opts.profile}（{profile['description']}）"
        + ("，仅主机发现 -sn" if opts.discover_only else ""),
        "authorization": ", ".join(opts.allow) if opts.allow else "未设置白名单",
        "started_at": started_at.strftime("%Y-%m-%d %H:%M:%S"),
        "discover_elapsed": f"{discover_elapsed:.1f}",
        "scan_elapsed": f"{scan_elapsed:.1f}",
        "elapsed": f"{(datetime.now() - started_at).total_seconds():.1f}",
        "nmap_calls": nmap_calls,
        "batch_size": opts.batch_size,
        "rate": opts.rate,
        "timing": opts.timing,
        "intensity": profile["version_intensity"],
        "rules_count": len(rules),
        "discover_only": opts.discover_only,
        "no_dns": opts.no_dns,
        "script_timeout": opts.script_timeout,
        "timeout_hosts": [a.ip for a in timeout_hosts],
        "peak_memory": f"{peak_memory_mb()} MB",
        "nmap_version": nmap_version,
    }

    payload = {
        "tool": {"name": APP_NAME, "version": APP_VERSION, "nmap": nmap_version},
        "meta": meta,
        "summary": summary,
        "assets": [asset_to_dict(a) for a in assets],
    }
    write_json(output_dir / "assets.json", payload)
    write_json(output_dir / "summary.json", summary)
    write_csv(output_dir / "assets.csv", assets)
    write_text_atomic(output_dir / "report.html", render_html(assets, summary, meta))

    if opts.discover_only:
        logger.info("主机发现结果：存活资产 %d", summary["assets"])
        for asset in sorted(assets, key=lambda a: a.ip):
            logger.info(
                "  %-16s %s",
                asset.ip,
                asset.hostname or asset.mac or "-",
            )
    else:
        logger.info(
            "扫描完成：资产 %d，开放端口 %d，风险项 %d（严重 %d / 高危 %d / 中危 %d / 低危 %d）",
            summary["assets"],
            summary["open_ports"],
            summary["findings"],
            summary["severity"]["critical"],
            summary["severity"]["high"],
            summary["severity"]["medium"],
            summary["severity"]["low"],
        )
        for asset in sorted(assets, key=lambda a: -a.risk_score):
            logger.info(
                "  %-16s 风险分 %3d [%s] 开放端口 %s%s",
                asset.ip,
                asset.risk_score,
                SEVERITY_LABEL[asset.risk_level],
                ", ".join(str(p.portid) for p in asset.open_ports) or "-",
                "  ← 重扫后仍超时，结果可能不完整" if asset.timed_out else "",
            )
        if timeout_hosts:
            logger.warning(
                "仍有 %d 台主机扫描超时，端口结果可能不完整：%s；可尝试 -timeout / -script-timeout 调大或用 -s quick 复核",
                len(timeout_hosts),
                ", ".join(a.ip for a in timeout_hosts),
            )
    try:
        shown_dir = output_dir.relative_to(Path.cwd())
    except ValueError:
        shown_dir = output_dir
    logger.info("结果目录：%s", shown_dir)

    if not assets:
        return 2

    if opts.fail_on:
        threshold = SEVERITY_ORDER[opts.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for a in assets for f in a.findings):
            logger.warning("命中 -fail-on %s 阈值，退出码 3", opts.fail_on)
            return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断（Ctrl+C）", file=sys.stderr)
        sys.exit(130)