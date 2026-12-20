import os
import re
import json
import html
import hashlib
import subprocess
import pathlib
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone

OUTPUT = pathlib.Path("package-output")
OUTPUT.mkdir(exist_ok=True)
LIMIT = 200 * 1024 * 1024
lines = [
    "实际安装包检查报告：哈希与指定检查模式",
    "时间：" + datetime.now(timezone.utc).isoformat(),
    "",
    "没有运行或安装目标软件；本程序未主动解压安装包，扫描器可能在内部解析、展开其支持的容器内容。",
    "本任务按配置执行 VirusTotal 哈希查询或 ClamAV 扫描，不上传安装包。",
    "",
]
failed = False


def get_json(url, headers):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "github-software-audit", **headers},
    )
    with urllib.request.urlopen(request, timeout=45) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise RuntimeError("接口响应超过大小上限")
        return json.loads(raw)


def github(path):
    return get_json(
        "https://api.github.com/" + path,
        {
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + os.environ["GH_API_TOKEN"],
        },
    )

def scan_package(destination):
    lines.append("")
    lines.append("【ClamAV 实际安装包扫描】")

    if os.environ.get("CLAM_PREP_STATUS") != "success":
        raise RuntimeError("ClamAV 安装或病毒库更新未成功，未执行扫描")

    # 扫描器子进程不继承 GitHub 令牌或其他环境密钥。
    scanner_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": os.environ["RUNNER_TEMP"],
        "TMPDIR": os.environ["RUNNER_TEMP"],
        "LC_ALL": "C",
    }

    version = subprocess.run(
        ["/usr/bin/clamscan", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        env=scanner_env,
    )
    if version.returncode != 0:
        raise RuntimeError("无法读取 ClamAV 版本，未执行扫描")

    lines.append("工具与病毒库信息：" + version.stdout.strip()[:300])

    log_path = OUTPUT / "clamav-package.txt"
    try:
        with log_path.open("w", encoding="utf-8") as log:
            result = subprocess.run(
                [
                    "/usr/bin/clamscan",
                    "--infected",
                    "--stdout",
                    "--max-filesize=200M",
                    "--max-scansize=500M",
                    "--max-recursion=20",
                    "--max-files=10000",
                    "--alert-exceeds-max=yes",
                    "--alert-encrypted=yes",
                    str(destination),
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=180,
                env=scanner_env,
            )
    except subprocess.TimeoutExpired:
        raise RuntimeError("ClamAV 扫描超时，结果不完整") from None

    with log_path.open("r", encoding="utf-8", errors="replace") as log:
        text = log.read(256 * 1024)
        truncated = bool(log.read(1))

    lines.append("ClamAV 退出码：" + str(result.returncode))
    for label in (
        "Scanned files",
        "Infected files",
        "Total errors",
        "Data scanned",
        "Time",
    ):
        match = re.search(
            r"^" + re.escape(label) + r":\s*(.*)$",
            text,
            re.MULTILINE,
        )
        if match:
            lines.append(label + "：" + match.group(1)[:150])

    for row in [
        row for row in text.splitlines()
        if row.rstrip().endswith(" FOUND")
    ][:10]:
        lines.append(
            "- 引擎告警："
            + row.replace(str(destination), "选定安装包")[:500]
        )

    scanned = re.search(r"^Scanned files:\s*(\d+)", text, re.MULTILINE)
    errors = re.search(r"^Total errors:\s*(\d+)", text, re.MULTILINE)
    limits = "Heuristics.Limits.Exceeded" in text
    encrypted = "Heuristics.Encrypted" in text

    lines.append("扫描详情保存于 clamav-package.txt。")
    lines.append("不运行目标软件；扫描器会尝试解析其支持的容器格式。")
    lines.append("扫描文件数不等于安装包内部所有文件均已检查。")
    lines.append("不支持的格式、混淆或未知威胁仍可能造成漏检。")

    if limits:
        lines.append("[覆盖受限] 遇到扫描大小、文件数或层级限制。")
    if encrypted:
        lines.append("[覆盖受限] 检测到加密内容，无法完整检查。")

    if result.returncode == 1:
        lines.append("[告警] 存在匹配，需核实具体特征。")
        lines.append("匹配可能是威胁特征，也可能是加密或限制告警。")
        raise RuntimeError("ClamAV 存在告警，不能标为无告警完成")

    if result.returncode != 0:
        raise RuntimeError("ClamAV 异常退出，扫描未正常完成")

    if not scanned or int(scanned.group(1)) == 0:
        raise RuntimeError("未确认 ClamAV 实际扫描到文件")

    if (
        truncated
        or (errors and int(errors.group(1)) > 0)
        or re.search(r"\b(?:ERROR|WARNING)\b", text)
        or limits
        or encrypted
    ):
        raise RuntimeError("ClamAV 日志存在错误、警告或覆盖限制")

    lines.append("[完成] 本次 ClamAV 未报告威胁匹配。")
    lines.append("结论仅限本次扫描，不是安全保证。")

def run():
    target = os.environ["TARGET_REPO"].strip().rstrip("/")
    if target.endswith(".git"):
        target = target[:-4]

    match = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
        target,
    )
    if not match or any(x in (".", "..") for x in match.groups()):
        raise RuntimeError("仓库地址格式不正确")

    owner, repo = match.groups()
    version = os.environ.get("TARGET_VERSION", "latest").strip() or "latest"
    asset_name = os.environ.get("TARGET_ASSET", "").strip()

    metadata = github(f"repos/{owner}/{repo}")
    if metadata.get("private"):
        raise RuntimeError("只支持公开仓库")

    if version == "latest":
        release = github(f"repos/{owner}/{repo}/releases/latest")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", version):
            raise RuntimeError("版本标签格式不符合当前支持范围")
        release = github(
            f"repos/{owner}/{repo}/releases/tags/"
            + urllib.parse.quote(version, safe="")
        )

    tag = release["tag_name"]
    lines.extend([
        "目标仓库：" + target,
        "实际发布版本：" + tag,
        "Release 页面：" + str(release["html_url"]),
        "",
    ])

    assets = release.get("assets", [])
    candidates = [
        asset for asset in assets
        if str(asset.get("name", "")).lower().endswith((".exe", ".msi", ".zip"))
    ]

    if asset_name:
        selected = [
            asset for asset in candidates
            if asset.get("name") == asset_name
        ]
        if len(selected) != 1:
            raise RuntimeError("指定附件未找到或不属于支持的 EXE、MSI、ZIP")
        asset = selected[0]
    elif len(candidates) == 1:
        asset = candidates[0]
    else:
        lines.append("[未执行] 无法唯一确定你实际要安装的附件。")
        lines.append("请下次在 asset_name 输入框填写以下完整文件名之一：")
        for item in candidates[:40]:
            size = int(item.get("size", 0)) / 1024 / 1024
            lines.append(f"- {item['name']}（约 {size:.1f} MB）")
        if not candidates:
            lines.append("- 没有找到 EXE、MSI 或 ZIP 附件。")
        lines.append("未下载安装包，也未查询 VirusTotal。")
        return

    lines.append("选定附件：" + asset["name"])
    lines.append("GitHub 附件 ID：" + str(asset["id"]))
    lines.append("附件更新时间：" + str(asset.get("updated_at")))

    expected_size = int(asset.get("size", 0))
    if expected_size <= 0 or expected_size > LIMIT:
        raise RuntimeError("附件为空或超过本阶段 200 MB 下载上限")

    url = str(asset["browser_download_url"])
    parsed = urllib.parse.urlparse(url)
    expected_prefix = f"/{owner}/{repo}/releases/download/"
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != "github.com"
        or not parsed.path.lower().startswith(expected_prefix.lower())
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError("附件下载地址不符合 GitHub Release 地址要求")

    # 下载请求不携带 GitHub 令牌或 VirusTotal 密钥。
    # 使用固定临时文件名，不把不可信附件名当成本地路径。
    destination = pathlib.Path(os.environ["RUNNER_TEMP"]) / "audit-package.bin"
    digest = hashlib.sha256()
    total = 0
    request = urllib.request.Request(
        url, headers={"User-Agent": "github-software-audit"}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            with destination.open("wb") as output:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    if total > LIMIT:
                        raise RuntimeError("实际下载超过 200 MB 上限")
                    digest.update(block)
                    output.write(block)

        if total != expected_size:
            raise RuntimeError("实际下载大小与 GitHub 附件信息不一致")

        sha256 = digest.hexdigest()
        lines.append("[完成] 安装包下载与 SHA-256 计算完成。")
        lines.append("实际字节数：" + str(total))
        lines.append("SHA-256：" + sha256)
        lines.append("VirusTotal 页面：https://www.virustotal.com/gui/file/" + sha256)

        publisher_digest = asset.get("digest")
        if publisher_digest:
            lines.append("GitHub 提供的摘要：" + str(publisher_digest))
            if str(publisher_digest).startswith("sha256:"):
                if publisher_digest != "sha256:" + sha256:
                    raise RuntimeError("下载文件与 GitHub 提供的 SHA-256 不一致")
                lines.append("[完成] 与 GitHub 提供的 SHA-256 一致。")
        else:
            lines.append("[未覆盖] GitHub 未提供附件摘要用于额外比对。")

        if os.environ.get("PACKAGE_MODE", "vt") == "clamav":
            scan_package(destination)
            return
        
        key = os.environ.get("VT_API_KEY", "").strip()
        if not key:
            lines.append("[未执行] 未配置 VirusTotal 密钥。")
            return

        try:
            result = get_json(
                "https://www.virustotal.com/api/v3/files/" + sha256,
                {"x-apikey": key},
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                lines.append("[未收录] VirusTotal 没有这个哈希的记录。")
                lines.append("没有上传文件；不能将未收录理解为无风险。")
                return
            if exc.code == 429:
                lines.append("[未完成] VirusTotal 限流或额度不足。")
                return
            raise RuntimeError(f"VirusTotal 查询失败，HTTP {exc.code}") from None

        attributes = result.get("data", {}).get("attributes", {})
        statistics = attributes.get("last_analysis_stats")
        if not isinstance(statistics, dict) or not statistics:
            raise RuntimeError("VirusTotal 未返回有效的分析统计")

        lines.append("")
        lines.append("[完成] VirusTotal 历史结果查询成功。")
        labels = {
            "malicious": "恶意判定",
            "suspicious": "可疑判定",
            "undetected": "未检出",
            "harmless": "无害判定",
            "timeout": "超时",
            "confirmed-timeout": "确认超时",
            "failure": "失败",
            "type-unsupported": "不支持此文件类型",
        }
        for name, value in statistics.items():
            lines.append(f"- {labels.get(name, name)}：{value}")

        timestamp = attributes.get("last_analysis_date")
        if isinstance(timestamp, (int, float)):
            lines.append(
                "历史分析时间："
                + datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
            )
        else:
            lines.append("[未覆盖] 未返回历史分析时间。")

        lines.append("说明：查询的是已有历史结果，没有主动重新扫描。")
        if statistics.get("malicious", 0) or statistics.get("suspicious", 0):
            lines.append("提示：存在引擎告警，需要核实；可能包含误报。")
        else:
            lines.append("提示：返回统计没有恶意或可疑判定，不等于安全保证。")

    finally:
        if destination.exists():
            destination.unlink()


try:
    run()
except Exception as exc:
    failed = True
    lines.append("")
    lines.append("[失败] " + str(exc)[:400])

lines.extend([
    "",
    "【本阶段未覆盖】",
    "- 数字签名、依赖漏洞和安装包内部内容的完整审查；本任务只执行指定模式，其他模式结果请查看对应任务。",
    "- 软件实际运行行为和信息传输是否必要。",
    "- 无法证明安装包与源码一致。",
    "- 本报告与源码报告分别选取 Release；请核对实际版本是否相同。",
    "",
    "结论：请结合已完成项、告警和未覆盖项判断，不能作为安全认证。",
])

report = "\n".join(lines)
(OUTPUT / "report.txt").write_text(report, encoding="utf-8")
print(report)

with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
    summary.write("## 安装包哈希与 VirusTotal 报告\n\n")
    summary.write("<pre>" + html.escape(report) + "</pre>\n")

if failed:
    raise SystemExit(1)
