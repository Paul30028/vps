#!/usr/bin/env python3
"""
exit-switch — LA 精品 CN2 (104.233.238.215) <-> SV 双家宽 (204.202.3.160)
一键无感出口切换工具（客户端零改动，支持全局落地 / 智能分流落地 / 单机直出）
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

AGSBX_DIR = Path("/root/agsbx")
XR_JSON = AGSBX_DIR / "xr.json"
XR_BIN = AGSBX_DIR / "xray"
LANDING_CONF = AGSBX_DIR / "landing.json"
DEFAULT_SMART_DOMAINS = [
    "domain:netflix.com",
    "domain:nflxvideo.net",
    "domain:nflxso.net",
    "domain:disneyplus.com",
    "domain:bamgrid.com",
    "domain:youtube.com",
    "domain:googlevideo.com",
    "domain:ytimg.com",
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
    "domain:claude.ai",
    "domain:anthropic.com",
    "domain:gemini.google.com",
    "domain:tiktok.com",
    "domain:tiktokv.com",
    "domain:ip.sb",
    "domain:ipinfo.io",
]


def cprint(msg: str, color: str = "") -> None:
    codes = {"green": "\033[32m", "yellow": "\033[33m", "red": "\033[31m", "cyan": "\033[36m"}
    if color in codes:
        print(f"{codes[color]}{msg}\033[0m")
    else:
        print(msg)


def die(msg: str, code: int = 1) -> None:
    cprint(f"❌ 错误：{msg}", "red")
    sys.exit(code)


def write_secure_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_name, str(path))
    except Exception:
        if fd != -1:
            os.close(fd)
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def parse_vless_uri(uri: str) -> dict:
    uri = uri.strip()
    if not uri.startswith("vless://"):
        die("请输入以 vless:// 开头的落地机节点链接！")
    parsed = urllib.parse.urlparse(uri)
    qs = urllib.parse.parse_qs(parsed.query)

    def q1(key: str, default: str = "") -> str:
        vals = qs.get(key)
        return vals[0].strip() if vals else default

    uuid = urllib.parse.unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    security = q1("security", "reality")
    sni = q1("sni", "learn.microsoft.com")
    pbk = q1("pbk", "")
    sid = q1("sid", "")
    fp = q1("fp", "chrome")
    flow = q1("flow", "xtls-rprx-vision")
    encryption = q1("encryption", "none")

    if not uuid or not host:
        die("vless:// 链接缺少 UUID 或服务器 IP！")
    if security == "reality" and not pbk:
        die("Reality 链接缺少公钥参数 pbk！")

    return {
        "host": host,
        "port": int(port),
        "uuid": uuid,
        "encryption": encryption,
        "flow": flow,
        "security": security,
        "sni": sni,
        "pbk": pbk,
        "sid": sid,
        "fp": fp,
        "smart_domains": DEFAULT_SMART_DOMAINS,
    }


def build_landing_outbound(cfg: dict) -> dict:
    outbound = {
        "tag": "sv-landing",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": cfg["host"],
                    "port": int(cfg["port"]),
                    "users": [
                        {
                            "id": cfg["uuid"],
                            "encryption": cfg.get("encryption", "none"),
                            "flow": cfg.get("flow", "xtls-rprx-vision"),
                        }
                    ],
                }
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": cfg.get("security", "reality"),
            "realitySettings": {
                "fingerprint": cfg.get("fp", "chrome"),
                "serverName": cfg["sni"],
                "publicKey": cfg["pbk"],
                "shortId": cfg.get("sid", ""),
                "spiderX": "",
            },
        },
    }
    return outbound


def load_xr_json() -> dict:
    if not XR_JSON.is_file():
        die(f"未找到 Xray 配置文件：{XR_JSON}")
    with XR_JSON.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_landing_conf() -> dict:
    if not LANDING_CONF.is_file():
        die("尚未绑定落地机，请先执行：exit-switch init")
    with LANDING_CONF.open("r", encoding="utf-8") as f:
        return json.load(f)


def validate_and_apply(new_cfg: dict, dry_run: bool = False) -> None:
    backup = AGSBX_DIR / "xr.json.switch.bak"
    shutil.copy2(XR_JSON, backup)
    try:
        write_secure_json(XR_JSON, new_cfg)
        if not dry_run:
            if XR_BIN.is_file():
                res = subprocess.run(
                    [str(XR_BIN), "run", "-test", "-c", str(XR_JSON)],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"Xray 配置校验失败：\n{res.stderr or res.stdout}")
            res = subprocess.run(["systemctl", "restart", "xr"], capture_output=True, text=True)
            if res.returncode != 0:
                raise RuntimeError(f"重启 xr 服务失败：{res.stderr}")
            chk = subprocess.run(["systemctl", "is-active", "xr"], capture_output=True, text=True)
            if chk.stdout.strip() != "active":
                raise RuntimeError("xr 服务重启后未处于 active 状态")
    except Exception as exc:
        shutil.copy2(backup, XR_JSON)
        if not dry_run:
            subprocess.run(["systemctl", "restart", "xr"], capture_output=True)
        die(f"{exc}\n已自动回滚到上一个可用配置，现有服务未受影响！")
    finally:
        if backup.exists():
            backup.unlink()


def get_current_mode(xr_cfg: dict) -> str:
    outbounds = xr_cfg.get("outbounds", [])
    has_landing = any(o.get("tag") == "sv-landing" for o in outbounds)
    if not has_landing:
        return "off"
    rules = xr_cfg.get("routing", {}).get("rules", [])
    for r in rules:
        if r.get("outboundTag") == "sv-landing":
            if "domain" in r:
                return "smart"
            return "on"
    # 若 sv-landing 排在 outbounds 第一位也视为全局开启
    if outbounds and outbounds[0].get("tag") == "sv-landing":
        return "on"
    return "off"


def apply_mode(mode: str, dry_run: bool = False) -> None:
    xr_cfg = load_xr_json()
    # 保留除 sv-landing 外的所有原有出站（如 direct）
    base_outbounds = [o for o in xr_cfg.get("outbounds", []) if o.get("tag") != "sv-landing"]
    if not any(o.get("tag") == "direct" for o in base_outbounds):
        base_outbounds.insert(0, {"protocol": "freedom", "tag": "direct"})

    if mode == "off":
        xr_cfg["outbounds"] = base_outbounds
        xr_cfg.pop("routing", None)
        validate_and_apply(xr_cfg, dry_run=dry_run)
        cprint("✅ 已切换为【单机直出模式】：流量直接从本机 (104.233.238.215) 出去。", "green")
        return

    landing_cfg = load_landing_conf()
    landing_out = build_landing_outbound(landing_cfg)
    # 防止回环：落地机 IP 本身必须始终直连
    landing_host_rule = {
        "type": "field",
        "ip": [f"{landing_cfg['host']}/32"],
        "outboundTag": "direct",
    }

    if mode == "on":
        xr_cfg["outbounds"] = [landing_out] + base_outbounds
        xr_cfg["routing"] = {
            "domainStrategy": "AsIs",
            "rules": [
                landing_host_rule,
                {"type": "field", "network": "tcp,udp", "outboundTag": "sv-landing"},
            ],
        }
        validate_and_apply(xr_cfg, dry_run=dry_run)
        cprint(
            f"✅ 已切换为【全局落地模式】：所有流量经本机 CN2 加密转发至 {landing_cfg['host']}:{landing_cfg['port']} 出口！",
            "green",
        )
    elif mode == "smart":
        domains = landing_cfg.get("smart_domains") or DEFAULT_SMART_DOMAINS
        xr_cfg["outbounds"] = base_outbounds + [landing_out]
        xr_cfg["routing"] = {
            "domainStrategy": "AsIs",
            "rules": [
                landing_host_rule,
                {"type": "field", "domain": domains, "outboundTag": "sv-landing"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
            ],
        }
        validate_and_apply(xr_cfg, dry_run=dry_run)
        cprint(
            f"✅ 已切换为【智能分流落地模式】：AI / Netflix / Disney+ / YouTube / TikTok 自动走 {landing_cfg['host']} 双家宽出口，其余流量本机直出！",
            "green",
        )


def cmd_init(uri_arg: str = "") -> None:
    if not uri_arg:
        cprint("请粘贴你在 204.202.3.160（硅谷双家宽落地机）上生成的 vless:// Reality 链接：", "yellow")
        uri_arg = input("> ").strip()
    cfg = parse_vless_uri(uri_arg)
    write_secure_json(LANDING_CONF, cfg)
    cprint(
        f"✅ 落地机配置已加密保存（0600）：{cfg['host']}:{cfg['port']}（SNI: {cfg['sni']}）",
        "green",
    )
    cprint("提示：现在可以随时运行 exit-switch on / smart / off 一键切换出口！", "cyan")


def cmd_status() -> None:
    xr_cfg = load_xr_json()
    mode = get_current_mode(xr_cfg)
    mode_desc = {
        "off": "单机直出（流量从本机 LA 精品 CN2 直接出去）",
        "on": "全局落地（全部流量加密转发至 SV 双家宽落地机出口）",
        "smart": "智能分流落地（AI/流媒体走 SV 双家宽，其余本机直出）",
    }[mode]
    cprint("================= 出口切换器状态 =================", "cyan")
    print(f"当前模式：{mode.upper()} — {mode_desc}")
    if LANDING_CONF.is_file():
        lc = load_landing_conf()
        print(f"已绑定落地机：{lc['host']}:{lc['port']}（SNI: {lc['sni']}）")
    else:
        print("已绑定落地机：未配置（请先运行 exit-switch init）")
    if shutil.which("systemctl"):
        chk = subprocess.run(["systemctl", "is-active", "xr"], capture_output=True, text=True)
        print(f"本机 Xray 服务：{chk.stdout.strip() or 'unknown'}")
    cprint("==================================================", "cyan")


def interactive_menu() -> None:
    while True:
        print()
        cmd_status()
        print("1. 开启【全局双家宽落地】   (全部流量走 204.202.3.160 出口)")
        print("2. 开启【智能分流落地】     (仅 AI/Netflix/Disney+/YouTube/TikTok 走落地，省流量)")
        print("3. 关闭落地【单机直出】     (仅用本机 LA 精品 CN2 单独出口)")
        print("4. 绑定/更新落地机链接      (粘贴 204.202.3.160 的 vless:// 链接)")
        print("0. 退出")
        choice = input("\n请选择 [0-4]：").strip()
        if choice == "1":
            apply_mode("on")
        elif choice == "2":
            apply_mode("smart")
        elif choice == "3":
            apply_mode("off")
        elif choice == "4":
            cmd_init()
        elif choice in ("0", ""):
            break
        else:
            cprint("无效选项，请输入 0-4", "yellow")


def main() -> None:
    args = sys.argv[1:]
    if not args:
        interactive_menu()
        return
    cmd = args[0].lower()
    if cmd == "init":
        cmd_init(args[1] if len(args) > 1 else "")
    elif cmd in ("on", "off", "smart"):
        apply_mode(cmd)
    elif cmd == "status":
        cmd_status()
    elif cmd in ("-h", "--help", "help"):
        print("用法：exit-switch [init <vless://...> | on | smart | off | status]")
    else:
        die(f"未知命令：{cmd}（支持 init / on / smart / off / status）")


if __name__ == "__main__":
    main()
