import os
import re
import sys
import json
import html
import time
import hashlib
import pathlib
import subprocess
import urllib.request
import urllib.error
import urllib.parse
import tomllib
from datetime import datetime, timezone

OUT = pathlib.Path("all-output")
OUT.mkdir(exist_ok=True)
STATE_FILE = OUT / "state.json"
LIMIT = 200 * 1024 * 1024
STATE = {
    "time": datetime.now(timezone.utc).isoformat(),
    "items": [],
    "sha256": None,
    "asset": None,
    "repo": None,
    "release": None,
}


def add(section, status, message):
    STATE["items"].append({
        "section": section,
        "status": status,
        "message": str(message),
    })


def save():
    STATE_FILE.write_text(
        json.dumps(STATE, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def request_json(url, headers=None, data=None):
    payload = None
    if data is not None:
        payload = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "User-Agent": "github-software-audit",
            **({"Content-Type": "application/json"} if data is not None else {}),
            **(headers or {}),
        },
    )
    with urllib.request.urlopen(req, timeout=45) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise RuntimeError("接口响应超过 8 MiB 上限")
    return json.loads(raw)


def github(path):
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_API_TOKEN", "")
    if token:
        headers["Authorization"] = "Bearer " + token
    return request_json("https://api.github.com/" + path, headers)


def minimal_env():
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ["RUNNER_TEMP"],
        "TMPDIR": os.environ["RUNNER_TEMP"],
        "LC_ALL": "C",
        "SEMGREP_SEND_METRICS": "off",
    }


def command(args, filename, timeout=180):
    path = OUT / filename
    try:
        with path.open("w", encoding="utf-8") as output:
            result = subprocess.run(
                args,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=minimal_env(),
            )
        with path.open("r", encoding="utf-8", errors="replace") as source:
            text = source.read(512 * 1024)
            truncated = bool(source.read(1))
        return result.returncode, text, truncated
    except subprocess.TimeoutExpired:
        return None, "执行超时，详情可能不完整", False
    except Exception as exc:
        return None, str(exc)[:300], False


def source_stage():
    env = dict(os.environ)
    env.pop("VT_API_KEY", None)
    env["CLAM_PREP_STATUS"] = os.environ.get("TOOLS_STATUS", "failure")
    env["SEMGREP_SEND_METRICS"] = "off"

    try:
        with (OUT / "source-run.txt").open("w", encoding="utf-8") as log:
            result = subprocess.run(
                ["python3", "audit_source.py"],
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
                timeout=360,
            )

        report = pathlib.Path("audit-output/report.txt")
        if report.exists():
            text = report.read_text(encoding="utf-8", errors="replace")
            (OUT / "source-report.txt").write_text(text, encoding="utf-8")
            add("源码", "已执行", "源码详细报告见 source-report.txt。")
            if "覆盖限制" in text or "未完成或受限" in text:
                add("源码", "受限", "源码报告存在覆盖限制，不能作为通过。")
        else:
            add("源码", "失败", "没有生成源码报告，查看 source-run.txt。")

        if result.returncode != 0:
            add("源码", "失败", f"源码程序退出码：{result.returncode}。")
    except subprocess.TimeoutExpired:
        add("源码", "未完成", "源码检查超过 6 分钟，查看 source-run.txt。")
    except Exception as exc:
        add("源码", "失败", str(exc)[:300])


def download_package():
    target = os.environ["TARGET_REPO"].strip().rstrip("/")
    if target.endswith(".git"):
        target = target[:-4]
    match = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
        target,
    )
    if not match or any(part in (".", "..") for part in match.groups()):
        raise RuntimeError("仓库地址格式不正确")

    owner, repo = match.groups()
    metadata = github(f"repos/{owner}/{repo}")
    if metadata.get("private"):
        raise RuntimeError("只支持公开仓库")

    STATE["repo"] = target
    version = os.environ.get("TARGET_VERSION", "latest").strip() or "latest"
    if version == "latest":
        release = github(f"repos/{owner}/{repo}/releases/latest")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", version):
            raise RuntimeError("版本标签格式不符合当前支持范围")
        release = github(
            f"repos/{owner}/{repo}/releases/tags/"
            + urllib.parse.quote(version, safe="")
        )

    STATE["release"] = release["tag_name"]
    requested = os.environ.get("TARGET_ASSET", "").strip()
    assets = [
        asset for asset in release.get("assets", [])
        if str(asset.get("name", "")).lower().endswith((".exe", ".msi", ".zip"))
    ]
    selected = [asset for asset in assets if asset["name"] == requested]
    if not requested or len(selected) != 1:
        names = "\n".join(asset["name"] for asset in assets[:50])
        raise RuntimeError(
            "必须明确指定一个附件完整名称。可选附件：\n" + names
        )

    asset = selected[0]
    STATE["asset"] = asset["name"]
    size = int(asset.get("size", 0))
    if size <= 0 or size > LIMIT:
        raise RuntimeError("附件为空或超过 200 MiB 上限")

    url = asset["browser_download_url"]
    parsed = urllib.parse.urlparse(url)
    prefix = f"/{owner}/{repo}/releases/download/"
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != "github.com"
        or not parsed.path.lower().startswith(prefix.lower())
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError("附件下载地址不符合 GitHub Release 地址要求")

    suffix = pathlib.PurePosixPath(asset["name"]).suffix.lower()
    destination = pathlib.Path(os.environ["RUNNER_TEMP"]) / ("audit-target" + suffix)
    digest = hashlib.sha256()
    total = 0
    req = urllib.request.Request(
        url, headers={"User-Agent": "github-software-audit"}
    )

    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            with destination.open("wb") as output:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    if total > LIMIT:
                        raise RuntimeError("实际下载超过 200 MiB 上限")
                    digest.update(block)
                    output.write(block)

        if total != size:
            raise RuntimeError("实际大小与 GitHub 附件元数据不一致")

        sha256 = digest.hexdigest()
        STATE["sha256"] = sha256
        add("安装包", "完成", f"附件：{asset['name']}；字节数：{total}。")
        add("安装包", "完成", "SHA-256：" + sha256)

        published = asset.get("digest")
        if isinstance(published, str) and published.startswith("sha256:"):
            if published != "sha256:" + sha256:
                raise RuntimeError("下载内容与 GitHub SHA-256 不一致")
            add("安装包", "完成", "与 GitHub 提供的 SHA-256 一致。")
        else:
            add("安装包", "未覆盖", "GitHub 未提供可比对的 SHA-256 摘要。")

        return destination
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def package_clamav(path):
    if os.environ.get("TOOLS_STATUS") != "success":
        add("安装包 ClamAV", "未执行", "工具准备或病毒库更新未成功。")
        return

    code, version, _ = command(
        ["/usr/bin/clamscan", "--version"], "clamav-version.txt", 15
    )
    if code != 0:
        add("安装包 ClamAV", "失败", "无法读取工具版本。")
        return
    add("安装包 ClamAV", "信息", version.strip())

    code, text, truncated = command(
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
            str(path),
        ],
        "clamav-package.txt",
    )

    summary = []
    for label in ("Scanned files", "Infected files", "Total errors", "Data scanned"):
        match = re.search(r"^" + re.escape(label) + r":\s*(.*)$", text, re.M)
        if match:
            summary.append(label + "：" + match.group(1))
    add("安装包 ClamAV", "信息", "；".join(summary) + f"；退出码：{code}")

    scanned = re.search(r"^Scanned files:\s*(\d+)", text, re.M)
    errors = re.search(r"^Total errors:\s*(\d+)", text, re.M)
    limited = (
        truncated
        or "Heuristics.Limits.Exceeded" in text
        or "Heuristics.Encrypted" in text
        or bool(re.search(r"\b(?:ERROR|WARNING)\b", text))
        or bool(errors and int(errors.group(1)) > 0)
    )

    if code == 1:
        add("安装包 ClamAV", "告警", "有引擎匹配，详情见 clamav-package.txt。")
    elif code != 0:
        add("安装包 ClamAV", "失败", "扫描未正常完成，查看详情日志。")
    elif not scanned or int(scanned.group(1)) == 0 or limited:
        add("安装包 ClamAV", "受限", "未确认有效扫描或日志存在错误、限制。")
    else:
        add("安装包 ClamAV", "完成", "本次未报告威胁匹配，不代表安全。")

    add(
        "安装包 ClamAV", "限制",
        "扫描器可能内部展开容器；不能证明所有内部内容均已检查。"
    )


def signature_stage(path):
    if path.suffix.lower() == ".zip":
        add("数字签名", "未覆盖", "ZIP 本身不适用此检查，未检查其中 EXE/DLL。")
        return

    code, text, truncated = command(
        [
            "/usr/bin/osslsigncode", "verify",
            "-CAfile", "/etc/ssl/certs/ca-certificates.crt",
            "-in", str(path),
        ],
        "signature.txt",
        60,
    )

    if code is None:
        add("数字签名", "失败", text)
    elif truncated:
        add("数字签名", "受限", "签名日志摘要超过读取上限，查看 signature.txt。")
    elif code == 0:
        add(
            "数字签名", "完成",
            "osslsigncode 验证成功；这是 Ubuntu 信任库和此工具下的结果，"
            "不等同于 Windows 完整信任、吊销检查或发布者身份认证。"
        )
    else:
        add(
            "数字签名", "待核实",
            f"验证未成功，退出码 {code}。可能无签名、格式不支持、"
            "信任链不匹配或签名异常；不能仅凭退出码认定文件被篡改。"
            "查看 signature.txt。"
        )


def dependency_stage():
    root = pathlib.Path(os.environ["RUNNER_TEMP"]) / "software-audit/source"
    if not root.is_dir():
        add("依赖", "未执行", "没有找到已提取源码；源码下载失败或路径不匹配。")
        return

    queries = set()
    recognized = 0
    failures = 0

    files = sorted(root.rglob("*"))
    for path in files:
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        name = path.name
        if name not in (
            "package-lock.json", "Cargo.lock", "requirements.txt",
            "vcpkg.json", "vcpkg-configuration.json", ".gitmodules",
        ):
            continue

        recognized += 1
        if path.stat().st_size > 1024 * 1024:
            add("依赖", "受限", f"{rel} 超过 1 MiB 解析上限。")
            continue

        try:
            text = path.read_text(encoding="utf-8")
            if name == "package-lock.json":
                data = json.loads(text)
                packages = data.get("packages")
                if not isinstance(packages, dict):
                    add("依赖", "未覆盖", f"{rel}：暂不支持此锁文件布局。")
                    continue
                for location, item in packages.items():
                    if not location or not isinstance(item, dict):
                        continue
                    package = item.get("name") or location.rsplit("node_modules/", 1)[-1]
                    version = item.get("version", "")
                    if (
                        "node_modules/" in location
                        and not item.get("link")
                        and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9_.-]+)?", version)
                        and not str(item.get("resolved", "")).startswith(("git", "file:"))
                    ):
                        queries.add(("npm", package, version))
                    else:
                        add("依赖", "受限", f"{rel}：部分条目不是可查询的精确 npm 版本。")

            elif name == "Cargo.lock":
                data = tomllib.loads(text)
                for item in data.get("package", []):
                    source = item.get("source", "")
                    if source == "registry+https://github.com/rust-lang/crates.io-index":
                        queries.add(("crates.io", item["name"], item["version"]))
                    else:
                        add("依赖", "未覆盖", f"{rel}：本地、Git 或非默认 registry 依赖未查询。")

            elif name == "requirements.txt":
                for row in text.splitlines():
                    row = row.strip()
                    if not row or row.startswith("#"):
                        continue
                    match = re.fullmatch(
                        r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)", row
                    )
                    if match:
                        queries.add(("PyPI", match.group(1), match.group(2)))
                    else:
                        add("依赖", "未覆盖", f"{rel}：存在非简单精确锁定条目。")

            elif name in ("vcpkg.json", "vcpkg-configuration.json"):
                data = json.loads(text)
                declared = []
                if name == "vcpkg.json":
                    for item in data.get("dependencies", []):
                        declared.append(item if isinstance(item, str) else item.get("name", "?"))
                add(
                    "依赖", "未覆盖",
                    f"{rel}：发现 vcpkg 配置"
                    + ("，声明依赖：" + "、".join(declared[:40]) if declared else "")
                    + "。未解析实际构建版本、features 或传递依赖；"
                    "不将 vcpkg 名称强行映射到其他 OSV 生态。"
                )

            elif name == ".gitmodules":
                add(
                    "依赖", "未覆盖",
                    f"{rel}：发现 Git 子模块。当前 ZIP 不包含其完整内容，"
                    "未审查子模块代码或完整依赖。"
                )

        except Exception as exc:
            failures += 1
            add("依赖", "失败", f"{rel}：解析失败，{type(exc).__name__}。")

    if not recognized:
        add("依赖", "未覆盖", "没有发现本版支持的依赖文件，不能视为无依赖。")

    ordered = sorted(queries)
    if len(ordered) > 200:
        add("依赖", "受限", "精确依赖超过 200 项，只查询前 200 项。")
        ordered = ordered[:200]

    checked = 0
    findings = 0
    results = []
    for ecosystem, package, version in ordered:
        try:
            result = request_json(
                "https://api.osv.dev/v1/query",
                data={
                    "package": {"ecosystem": ecosystem, "name": package},
                    "version": version,
                },
            )
            if not isinstance(result, dict):
                raise RuntimeError("响应格式不正确")
            vulnerabilities = result.get("vulns", [])
            if not isinstance(vulnerabilities, list):
                raise RuntimeError("漏洞列表格式不正确")
            checked += 1
            ids = [item.get("id", "?") for item in vulnerabilities]
            results.append({
                "ecosystem": ecosystem,
                "name": package,
                "version": version,
                "vulnerabilities": ids,
            })
            if ids:
                findings += 1
                add(
                    "依赖", "告警",
                    f"{ecosystem} / {package} / {version}："
                    + "、".join(ids[:15])
                    + "。需核实适用性，不等于恶意行为。"
                )
        except Exception as exc:
            failures += 1
            add("依赖", "失败", f"{package} {version}：OSV 查询失败，{type(exc).__name__}。")
        time.sleep(0.1)

    (OUT / "dependency-results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    add(
        "依赖", "统计",
        f"可查询精确依赖：{len(ordered)}；成功查询：{checked}；"
        f"有漏洞记录的依赖：{findings}；解析或查询失败：{failures}。"
    )
    if not checked:
        add("依赖", "未完成", "没有成功查询任何精确依赖，不能报告“零漏洞通过”。")
    add(
        "依赖", "限制",
        "仅查询已识别的精确版本；未覆盖全部清单、传递依赖、"
        "环境条件及实际安装包中的依赖。OSV 结果不是完整漏洞保证。"
    )


def scan_mode():
    if os.environ.get("VT_API_KEY"):
        raise RuntimeError("扫描任务不应提供 VirusTotal 密钥")

    source_stage()

    try:
        dependency_stage()
    except Exception as exc:
        add("依赖", "失败", str(exc)[:300])

    package = None
    try:
        package = download_package()
    except Exception as exc:
        add("安装包", "失败", str(exc)[:1500])

    if package:
        try:
            for section, function in (
                ("安装包 ClamAV", package_clamav),
                ("数字签名", signature_stage),
            ):
                try:
                    function(package)
                except Exception as exc:
                    add(section, "失败", str(exc)[:300])
        finally:
            package.unlink(missing_ok=True)

    save()


def vt_mode():
    global STATE
    if STATE_FILE.exists():
        STATE = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    else:
        add("平台", "失败", "未取得扫描任务状态文件。")

    sha256 = STATE.get("sha256")
    key = os.environ.get("VT_API_KEY", "").strip()
    if not sha256 or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        add("VirusTotal", "未执行", "没有有效安装包 SHA-256。")
    elif not key:
        add("VirusTotal", "未执行", "未配置 VT_API_KEY。")
    else:
        try:
            result = request_json(
                "https://www.virustotal.com/api/v3/files/" + sha256,
                {"x-apikey": key},
            )
            attributes = result.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats")
            if not isinstance(stats, dict) or not stats:
                raise RuntimeError("没有有效分析统计")

            labels = {
                "malicious": "恶意",
                "suspicious": "可疑",
                "undetected": "未检出",
                "harmless": "无害判定",
                "timeout": "超时",
                "confirmed-timeout": "确认超时",
                "failure": "失败",
                "type-unsupported": "不支持类型",
            }
            add(
                "VirusTotal", "查询完成",
                "；".join(f"{labels.get(k, k)}：{v}" for k, v in stats.items())
            )

            date = attributes.get("last_analysis_date")
            if isinstance(date, (int, float)):
                add(
                    "VirusTotal", "历史日期",
                    datetime.fromtimestamp(date, timezone.utc).isoformat()
                )
            else:
                add("VirusTotal", "受限", "未返回历史分析日期。")

            if stats.get("malicious", 0) or stats.get("suspicious", 0):
                add("VirusTotal", "告警", "存在引擎告警，需核实是否误报。")

            if any(stats.get(k, 0) for k in (
                "timeout", "confirmed-timeout", "failure", "type-unsupported"
            )):
                add("VirusTotal", "受限", "部分引擎失败、超时或不支持，不能算通过。")

            add("VirusTotal", "说明", "只查询历史结果，没有上传文件或主动重新分析。")

        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                add("VirusTotal", "未收录", "没有这个哈希的记录，不等于安全。")
            elif exc.code == 429:
                add("VirusTotal", "未完成", "额度不足或限流。")
            else:
                add("VirusTotal", "失败", f"HTTP {exc.code}。")
        except Exception as exc:
            add("VirusTotal", "失败", str(exc)[:300])

    save()
    render()


def render():
    rows = [
        "GitHub 软件安装前统一检查报告",
        "报告生成时间：" + datetime.now(timezone.utc).isoformat(),
        "目标仓库：" + str(STATE.get("repo")),
        "安装包发布版本：" + str(STATE.get("release")),
        "安装包附件：" + str(STATE.get("asset")),
        "安装包 SHA-256：" + str(STATE.get("sha256")),
        "",
        "本平台没有运行、安装或编译目标软件。",
        "扫描器可能内部展开其支持的容器内容；没有上传安装包到 VirusTotal。",
        "GitHub 报告公开；不要提交个人或私有材料。",
        "",
    ]
    section = None
    for item in STATE["items"]:
        if item["section"] != section:
            section = item["section"]
            rows.extend(["", "【" + section + "】"])
        rows.append("[" + item["status"] + "] " + item["message"])

    rows.extend([
        "",
        "【统一结论】",
        "本报告不提供“安全通过”认证。",
        "失败、未执行、未覆盖、受限和告警应分别保留，不以绿勾代替安全结论。",
        "源码详细结果见 source-report.txt，请核对其中源码版本和提交。",
        "安装包与源码分别从 Release 获取；即使版本相同也不能证明构建一致。",
        "尚未覆盖：实际运行的信息读取、网络传输及其必要性；"
        "完整子模块；完整依赖；Windows 完整签名信任及吊销检查；"
        "所有安装包内部内容和未知后门。",
        "工具准备、源码及签名/杀毒原始日志请结合阅读。",
    ])
    text = "\n".join(rows)
    (OUT / "report.txt").write_text(text, encoding="utf-8")
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as output:
            output.write(
                "## 软件统一检查报告\n\n<pre>"
                + html.escape(text)
                + "</pre>\n"
            )


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "scan"
    try:
        if mode == "scan":
            scan_mode()
        elif mode == "vt":
            vt_mode()
        else:
            raise RuntimeError("未知运行模式")
    except Exception as exc:
        add("平台", "失败", str(exc)[:500])
        save()
        render()
        raise SystemExit(1)
