import os
import re
import io
import json
import html
import stat
import zipfile
import pathlib
import subprocess
import urllib.request
from datetime import datetime, timezone

ROOT = pathlib.Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "software-audit"
SOURCE = ROOT / "source"
OUTPUT = pathlib.Path("audit-output")
SOURCE.mkdir(parents=True, exist_ok=True)
OUTPUT.mkdir(exist_ok=True)

MAX_DOWNLOAD = 100 * 1024 * 1024
MAX_EXPANDED = 250 * 1024 * 1024
MAX_FILES = 20000
MAX_SCAN_FILE = 1024 * 1024

lines = [
    "GitHub 软件安装前检查报告：源码阶段",
    "时间：" + datetime.now(timezone.utc).isoformat(),
    "",
    "重要：当前只完成源码检查，完整平台尚未配置完毕。",
    "本次没有安装、编译或运行目标软件。",
    "风险线索不等于恶意证据；未发现线索不等于安全。",
    "",
]
gaps = []
counts = {}
technical_failure = False


def note(text):
    lines.append(text)


def api(path):
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        headers={
            "User-Agent": "github-software-audit",
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + os.environ["GH_API_TOKEN"],
        },
    )
    with urllib.request.urlopen(request, timeout=40) as response:
        return json.load(response)


def download(url):
    # 不向源码下载服务发送 GitHub 或 VirusTotal 密钥。
    request = urllib.request.Request(
        url, headers={"User-Agent": "github-software-audit"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        chunks = []
        size = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_DOWNLOAD:
                raise RuntimeError("源码压缩包超过 100 MB 下载上限")
            chunks.append(chunk)
        return b"".join(chunks)


def extract(data):
    total = 0
    extracted = 0
    skipped_links = 0
    seen = set()

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_FILES:
            raise RuntimeError("源码压缩包超过 20000 个条目上限")

        for item in entries:
            path = pathlib.PurePosixPath(item.filename)
            if (
                path.is_absolute()
                or ".." in path.parts
                or "\\" in item.filename
            ):
                raise RuntimeError("源码压缩包包含不符合要求的路径")

            if len(path.parts) < 2:
                if item.is_dir():
                    continue
                raise RuntimeError("源码压缩包包含异常的顶层文件")

            relative = pathlib.PurePosixPath(*path.parts[1:])
            mode = item.external_attr >> 16

            if stat.S_ISLNK(mode):
                skipped_links += 1
                continue

            if item.is_dir():
                continue

            if str(relative) in seen:
                raise RuntimeError("源码压缩包包含重复文件路径")
            seen.add(str(relative))

            total += item.file_size
            if total > MAX_EXPANDED:
                raise RuntimeError("源码解压体积超过 250 MB 上限")

            target = SOURCE.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)

            with archive.open(item) as source, target.open("wb") as output:
                copied = 0
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > item.file_size or copied > MAX_EXPANDED:
                        raise RuntimeError("解压文件大小异常")
                    output.write(chunk)

            extracted += 1

    note(f"[完成] 已提取 {extracted} 个普通文件。")
    if skipped_links:
        gaps.append(f"跳过 {skipped_links} 个符号链接")

    # 不采用待检测项目提供的 Semgrep 忽略配置。
    removed = 0
    for item in SOURCE.rglob(".semgrepignore"):
        if item.is_file():
            item.unlink()
            removed += 1
    if removed:
        note(f"[说明] 已移除 {removed} 个目标项目的 Semgrep 忽略文件。")

def clamav_scan():
    note("")
    note("【ClamAV 源码杀毒扫描】")

    if os.environ.get("CLAM_PREP_STATUS") != "success":
        note("[未执行] ClamAV 安装或病毒库更新未成功。")
        gaps.append("ClamAV 准备失败，没有执行杀毒扫描")
        return

    clean_env = dict(os.environ)
    for key in ("GH_API_TOKEN", "GITHUB_TOKEN", "VT_API_KEY"):
        clean_env.pop(key, None)
    clean_env["LC_ALL"] = "C"

    try:
        version = subprocess.run(
            ["clamscan", "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env=clean_env,
        )
        if version.returncode != 0:
            raise RuntimeError("无法读取 ClamAV 版本")

        note("工具与病毒库信息：" + version.stdout.strip()[:300])
        note("病毒库更新步骤已成功；版本与数据库日期见上方。")

        log_path = OUTPUT / "clamav-source.txt"
        command = [
            "clamscan",
            "--recursive=yes",
            "--infected",
            "--stdout",
            "--max-filesize=100M",
            "--max-scansize=250M",
            "--max-recursion=20",
            "--alert-exceeds-max=yes",
            str(SOURCE),
        ]

        with log_path.open("w", encoding="utf-8") as log:
            result = subprocess.run(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=180,
                env=clean_env,
            )

        with log_path.open("r", encoding="utf-8", errors="replace") as log:
            text = log.read(256 * 1024)
            truncated = bool(log.read(1))

        note("ClamAV 退出码：" + str(result.returncode))

        for label in (
            "Scanned directories",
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
                note(label + "：" + match.group(1)[:150])

        found = [
            row.replace(str(SOURCE) + "/", "")
            for row in text.splitlines()
            if row.rstrip().endswith(" FOUND")
        ]
        for row in found[:10]:
            note("- 引擎告警：" + row[:500])

        if len(found) > 10:
            note("其余告警见 clamav-source.txt。")

        scanned = re.search(r"^Scanned files:\s*(\d+)", text, re.MULTILINE)
        errors = re.search(r"^Total errors:\s*(\d+)", text, re.MULTILINE)

        if result.returncode == 0:
            note("[完成] 本次 ClamAV 未报告威胁匹配。")
        elif result.returncode == 1:
            note("[告警] ClamAV 报告了匹配，需要核实。")
            note("匹配可能是恶意特征、测试样本或扫描限制告警。")
        else:
            note("[失败] ClamAV 未正常完成。")
            gaps.append("ClamAV 扫描异常退出")

        if not scanned or int(scanned.group(1)) == 0:
            gaps.append("ClamAV 未确认实际扫描到文件")

        if errors and int(errors.group(1)) > 0:
            gaps.append("ClamAV 存在文件扫描错误")

        if re.search(r"\b(?:ERROR|WARNING)\b", text):
            gaps.append("ClamAV 日志包含错误或警告，请查看详情")

        if "Heuristics.Limits.Exceeded" in text:
            gaps.append("ClamAV 遇到扫描大小或层级限制，覆盖不完整")

        if truncated:
            gaps.append("ClamAV 日志较长，中文摘要未读取全部日志")

        note("说明：未检出不代表安全；加密、混淆及未知威胁可能漏检。")
        note("ClamAV 可解析部分容器格式，但不会运行目标程序。")

    except subprocess.TimeoutExpired:
        note("[未完成] ClamAV 扫描超时。")
        gaps.append("ClamAV 超时，扫描结果不完整")
    except Exception as exc:
        note("[失败] ClamAV 无法正常执行：" + str(exc)[:200])
        gaps.append("ClamAV 扫描发生技术失败")

RULES = [
    (
        "敏感信息访问",
        r"Login Data|logins\.json|key4\.db|wallet\.dat|"
        r"\.ssh[/\\]id_|\.aws[/\\]credentials|CryptUnprotectData",
    ),
    (
        "剪贴板访问",
        r"GetClipboardData|OpenClipboard|pyperclip|"
        r"navigator\.clipboard|QClipboard|Clipboard\.Get",
    ),
    (
        "键盘或屏幕访问",
        r"SetWindowsHookEx|GetAsyncKeyState|keylogg|"
        r"ImageGrab|BitBlt|pyautogui\.screenshot",
    ),
    (
        "网络发送、上传或遥测",
        r"requests\.post|HttpClient|fetch\s*\(|"
        r"XMLHttpRequest|upload|telemetry|sentry|webhook",
    ),
    (
        "第三方消息或临时收集服务",
        r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
        r"webhook\.site|requestbin|interact\.sh",
    ),
    (
        "下载执行或编码命令",
        r"Invoke-Expression|DownloadString|"
        r"powershell.{0,100}-(?:enc|encodedcommand)\b|"
        r"(?:curl|wget)[^\n|]{0,200}\|\s*(?:bash|sh)\b|"
        r"mshta\s+https?://",
    ),
    (
        "自启动、计划任务或服务",
        r"CurrentVersion.{0,10}Run|schtasks|"
        r"CreateService|New-Service|StartupApproved",
    ),
    (
        "安全防护设置修改",
        r"Set-MpPreference|Add-MpPreference|"
        r"DisableRealtimeMonitoring|netsh\s+advfirewall|"
        r"vssadmin\s+delete",
    ),
]

SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".cs", ".cpp", ".c", ".h",
    ".hpp", ".go", ".rs", ".java", ".kt", ".swift", ".rb", ".php",
    ".ps1", ".bat", ".cmd", ".sh", ".json", ".yaml", ".yml",
    ".toml", ".xml", ".ini", ".cfg", ".nsi", ".iss", ".wxs",
    ".vue", ".svelte", ".html",
}


def behavior_scan():
    note("")
    note("【专项行为线索检查】")
    note("这是文本特征检查，不是数据流分析，也不会自动认定后门。")
    note("示例位置只显示路径和行号，不显示源码或其中的凭据。")

    compiled = [(name, re.compile(pattern, re.I)) for name, pattern in RULES]
    examples = {name: [] for name, _ in RULES}
    counts.update({name: 0 for name, _ in RULES})
    examined = 0
    large = 0

    for path in SOURCE.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        if path.stat().st_size > MAX_SCAN_FILE:
            large += 1
            continue

        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="replace")
        examined += 1
        relative = str(path.relative_to(SOURCE))

        for number, line in enumerate(text.splitlines(), 1):
            for name, pattern in compiled:
                if pattern.search(line):
                    counts[name] += 1
                    if len(examples[name]) < 3:
                        examples[name].append(f"{relative}:{number}")

    note(f"检查了 {examined} 个源码或配置文件。")
    if examined == 0:
        gaps.append("专项检查未识别到可检查的源码文件")
    if large:
        gaps.append(f"专项检查跳过 {large} 个大于 1 MB 的文件")

    for name, _ in RULES:
        note(f"- {name}：发现 {counts[name]} 处匹配。")
        for example in examples[name]:
            note("  位置：" + example)

    note("说明：测试、示例、配置和正常功能也可能产生匹配。")
    note("信息读取与联网共同出现，不代表两者构成窃取链路。")


def semgrep_scan():
    note("")
    note("【Semgrep 常规源码安全检查】")

    result_file = OUTPUT / "semgrep.json"
    error_file = OUTPUT / "semgrep-errors.txt"

    command = [
        "semgrep", "scan",
        "--config", "p/security-audit",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-git-ignore",
        "--json",
        "--quiet",
        "--jobs", "2",
        "--timeout", "10",
        "--max-target-bytes", str(MAX_SCAN_FILE),
        str(SOURCE),
    ]

    try:
        with result_file.open("w") as output, error_file.open("w") as errors:
            completed = subprocess.run(
                command,
                stdout=output,
                stderr=errors,
                timeout=360,
                env={
                    **os.environ,
                    "GH_API_TOKEN": "",
                    "GITHUB_TOKEN": "",
                    "VT_API_KEY": "",
                    "SEMGREP_SEND_METRICS": "off",
                },
            )

        data = json.loads(result_file.read_text())
        findings = data.get("results")
        if not isinstance(findings, list):
            raise RuntimeError("Semgrep 未返回预期结果")

        scanned = len(data.get("paths", {}).get("scanned", []))
        errors = data.get("errors", [])

        note(f"报告的扫描文件数：{scanned}。")
        note(f"规则发现：{len(findings)} 条。")

        if completed.returncode != 0:
            gaps.append(f"Semgrep 返回异常退出码 {completed.returncode}")
        if errors:
            gaps.append(f"Semgrep 报告 {len(errors)} 条扫描错误")
            note("扫描错误详情（最多显示 10 条）：")
            for error in errors[:10]:
                if not isinstance(error, dict):
                    note("- 无法识别的错误格式")
                    continue

                error_type = str(error.get("type", "未知类型"))
                error_path = str(error.get("path", "未提供路径"))
                error_path = error_path.replace(str(SOURCE) + "/", "")
                message = str(error.get("message", "未提供说明"))
                message = message.replace(str(SOURCE) + "/", "")
                message = " ".join(message.split())[:400]

                note(f"- 类型：{error_type}")
                note(f"  文件：{error_path}")
                note(f"  说明：{message}")

        if scanned == 0:
            gaps.append("Semgrep 未报告实际扫描文件")

        for item in findings[:12]:
            path = item.get("path", "")
            try:
                path = str(pathlib.Path(path).relative_to(SOURCE))
            except ValueError:
                path = str(path)
            number = item.get("start", {}).get("line", "?")
            rule = item.get("check_id", "未知规则")
            note(f"- {path}:{number} | {rule}")

        if len(findings) > 12:
            note("其余发现保留在 semgrep.json 中。")

        note("规则发现主要是安全缺陷或危险模式，不等于恶意行为。")
        note("不同语言的规则覆盖不同，扫描文件数不代表审查了全部逻辑。")

    except subprocess.TimeoutExpired:
        gaps.append("Semgrep 超过 6 分钟限制，结果不完整")
    except Exception as exc:
        gaps.append("Semgrep 未成功完成：" + type(exc).__name__)


try:
    target = os.environ.get("TARGET_REPO", "").strip().rstrip("/")
    if target.endswith(".git"):
        target = target[:-4]

    match = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
        target,
    )
    if not match or any(part in (".", "..") for part in match.groups()):
        raise RuntimeError("请输入规范的 GitHub 仓库地址")

    owner, name = match.groups()
    version = os.environ.get("TARGET_VERSION", "latest").strip() or "latest"
    if version != "latest" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", version):
        raise RuntimeError("本阶段指定版本只支持普通标签名；不要填写分支路径")

    metadata = api(f"repos/{owner}/{name}")
    if metadata.get("private"):
        raise RuntimeError("仅支持公开仓库")

    note("目标仓库：" + target)
    note("Star 数：" + str(metadata.get("stargazers_count", 0)))
    note("说明：Star 数仅供参考，不用于判定安全。")
    note("是否 Fork：" + str(metadata.get("fork")))
    note("是否已归档：" + str(metadata.get("archived")))

    if version == "latest":
        try:
            release = api(f"repos/{owner}/{name}/releases/latest")
            reference = release["tag_name"]
            note("选定发布版本：" + reference)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
            reference = metadata["default_branch"]
            gaps.append("没有正式最新版 Release，改为检查默认分支")
            note("选定默认分支：" + reference)
    else:
        reference = version
        release = api(
            f"repos/{owner}/{name}/releases/tags/"
            + urllib.parse.quote(reference, safe="")
        )
        note("指定发布版本：" + release["tag_name"])

    commit = api(
        f"repos/{owner}/{name}/commits/"
        + urllib.parse.quote(reference, safe="")
    )["sha"]
    note("固定源码提交：" + commit)

    raw = download(f"https://codeload.github.com/{owner}/{name}/zip/{commit}")
    extract(raw)
    behavior_scan()
    semgrep_scan()
    clamav_scan()

except Exception as exc:
    technical_failure = True
    note("")
    note("[失败] 源码检查无法正常继续。")
    note("原因：" + str(exc)[:300])
    gaps.append("源码检查存在技术失败")

note("")
note("【覆盖范围与结论】")
for gap in gaps:
    note("- 未完成或受限：" + gap)

note("- 本源码任务不覆盖：实际安装包、依赖漏洞、数字签名、VirusTotal；安装包哈希及 VirusTotal 结果请查看同次运行的安装包阶段报告。")
note("- 未运行软件；未检查实际网络传输内容。")
note("- ZIP 源码不包含子模块或 Git LFS 对象的完整内容。")
note("- 不包括完整历史，也不能证明源码与安装包一致。")
note("- 专项文本检查不能追踪跨文件数据流。")

if technical_failure:
    note("结论：本轮检查失败，不能据此判断软件风险。")
elif gaps:
    note("结论：源码检查存在覆盖限制，需要继续完善或核实。")
else:
    note("结论：源码阶段已执行完成，请审阅线索；不是安全认证。")

report = "\n".join(lines)
(OUTPUT / "report.txt").write_text(report, encoding="utf-8")

print(report)
with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
    summary.write("## 源码阶段中文报告\n\n")
    summary.write("<pre>" + html.escape(report) + "</pre>\n")

if technical_failure:
    raise SystemExit(1)
