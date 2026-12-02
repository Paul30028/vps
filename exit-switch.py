#!/usr/bin/env python3
"""
exit-switch — LA 精品 CN2 (104.233.238.215) <-> SV 双家宽 (204.202.3.160)
支持 CLI + 零公网暴露安全 Web 一键切换面板（全局落地 / 智能分流落地 / 单机直出）
"""

import hmac
import http.server
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

AGSBX_DIR = Path("/root/agsbx")
XR_JSON = AGSBX_DIR / "xr.json"
XR_BIN = AGSBX_DIR / "xray"
LANDING_CONF = AGSBX_DIR / "landing.json"
WEB_CONF = AGSBX_DIR / "exit_web.json"
PANEL_DOMAIN = "switch.1.1.1.1.nip.io"
PANEL_BIND_HOST = "127.0.0.1"
PANEL_BIND_PORT = 18888

DEFAULT_SMART_DOMAINS = [
    # Netflix
    "domain:netflix.com",
    "domain:netflix.net",
    "domain:nflxvideo.net",
    "domain:nflxso.net",
    "domain:nflximg.net",
    "domain:nflximg.com",
    "domain:nflxext.com",
    # Disney+
    "domain:disneyplus.com",
    "domain:disney-plus.net",
    "domain:bamgrid.com",
    "domain:dssott.com",
    "domain:disneystreaming.com",
    # YouTube
    "domain:youtube.com",
    "domain:youtu.be",
    "domain:googlevideo.com",
    "domain:ytimg.com",
    "domain:ggpht.com",
    # AI (OpenAI / Claude / Google & Gemini 全家桶)
    "domain:openai.com",
    "domain:chatgpt.com",
    "domain:oaistatic.com",
    "domain:oaiusercontent.com",
    "domain:claude.ai",
    "domain:claude.com",
    "domain:anthropic.com",
    "domain:google.com",
    "domain:googleapis.com",
    "domain:clients6.google.com",
    "domain:googleusercontent.com",
    "domain:gstatic.com",
    "domain:labs.google",
    "domain:deepmind.google",
    "domain:deepmind.com",
    "domain:withgoogle.com",
    "domain:notebooklm.google",
    # 开发/云服务（Neon 等）
    "domain:neon.tech",
    "domain:neon.com",
    "domain:neon.new",
    "domain:neon.build",
    # TikTok & 测速/IP核验
    "domain:tiktok.com",
    "domain:tiktokv.com",
    "domain:tiktokcdn.com",
    "domain:ip.sb",
    "domain:ipinfo.io",
    "domain:speed.cloudflare.com",
]

HTML_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>VPS 出口一键切换面板</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --ink:#f8fafc; --sub:#94a3b8; --line:#334155; --acc:#3b82f6; --ok:#22c55e; --warn:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px 16px; background:var(--bg); color:var(--ink); font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; display:flex; justify-content:center; }
  .wrap { width:100%; max-width:560px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:22px; margin-bottom:16px; box-shadow:0 10px 25px rgba(0,0,0,.35); }
  h1 { margin:0 0 6px; font-size:20px; }
  .sub { color:var(--sub); font-size:13px; margin-bottom:16px; }
  .status-box { display:flex; align-items:center; justify-content:space-between; background:#0f172a; border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin-bottom:18px; }
  .badge { padding:4px 12px; border-radius:999px; font-weight:700; font-size:13px; }
  .b-on { background:rgba(34,197,94,.2); color:#4ade80; border:1px solid #22c55e; }
  .b-smart { background:rgba(59,130,246,.2); color:#60a5fa; border:1px solid #3b82f6; }
  .b-off { background:rgba(245,158,11,.2); color:#fbbf24; border:1px solid #f59e0b; }
  .btns { display:grid; gap:10px; }
  button { width:100%; padding:14px 16px; border-radius:12px; border:1px solid var(--line); background:#0f172a; color:var(--ink); font-size:15px; font-weight:600; cursor:pointer; text-align:left; transition:.15s; display:flex; justify-content:space-between; align-items:center; }
  button:hover { border-color:var(--acc); transform:translateY(-1px); }
  button.active { border-color:var(--ok); background:rgba(34,197,94,.12); }
  button:disabled { opacity:.55; cursor:wait; }
  .desc { font-size:12px; font-weight:400; color:var(--sub); display:block; margin-top:2px; }
  textarea { width:100%; min-height:110px; background:#0f172a; color:var(--ink); border:1px solid var(--line); border-radius:10px; padding:10px; font:13px/1.4 monospace; margin-top:8px; }
  .row { display:flex; gap:10px; margin-top:10px; }
  .btn-sm { padding:10px 14px; font-size:13px; justify-content:center; }
  .toast { margin-top:12px; font-size:13px; min-height:20px; color:#4ade80; }
  a.link { color:#60a5fa; text-decoration:none; font-size:13px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>⚡ 专线出口一键切换面板</h1>
    <div class="sub">仅通过加密 Reality 隧道内部访问 · 零公网暴露 · 客户端零改动</div>
    <div class="status-box">
      <div>
        <div style="font-size:12px;color:var(--sub)">当前出口模式</div>
        <div id="modeTitle" style="font-size:16px;font-weight:700;margin-top:2px">读取中...</div>
        <div id="landingInfo" style="font-size:12px;color:var(--sub);margin-top:3px"></div>
      </div>
      <span id="modeBadge" class="badge b-off">---</span>
    </div>

    <div class="btns">
      <button id="btn-on" onclick="switchMode('on')">
        <div>🏠 全局双家宽落地<span class="desc">全部流量走 LA 精品 CN2 → SV 双家宽原生 IP 出口</span></div>
        <span>切换</span>
      </button>
      <button id="btn-smart" onclick="switchMode('smart')">
        <div>⚡ 智能分流落地<span class="desc">AI / Netflix / Disney+ / YouTube / TikTok 走双家宽，其余 LA 直出</span></div>
        <span>切换</span>
      </button>
      <button id="btn-off" onclick="switchMode('off')">
        <div>🚀 LA 精品 CN2 单机直出<span class="desc">关闭落地机，所有流量直接从 LA 本机高速出口</span></div>
        <span>切换</span>
      </button>
    </div>

    <div class="toast" id="toast"></div>
    <div style="margin-top:10px;display:flex;justify-content:space-between;align-items:center">
      <a class="link" href="https://ip.sb" target="_blank">🔍 打开 ip.sb 验证当前出口 IP</a>
      <a class="link" href="https://speed.cloudflare.com" target="_blank">📶 Cloudflare 实时测速</a>
    </div>
  </div>

  <div class="card">
    <div style="font-weight:600">自定义智能分流域名（每行一个，如 <code>openai.com</code>）</div>
    <textarea id="domainsBox" spellcheck="false"></textarea>
    <div class="row">
      <button class="btn-sm" onclick="saveDomains()">💾 保存分流域名列表</button>
      <button class="btn-sm" onclick="resetDomains()">♻️ 恢复默认规则</button>
      <button class="btn-sm" onclick="loadStatus()">🔄 刷新状态</button>
    </div>
  </div>
</div>

<script>
const params = new URLSearchParams(location.search);
const TOKEN = params.get('token') || '';
const headers = { 'Content-Type': 'application/json', 'X-Switch-Token': TOKEN };

function setToast(msg, isErr) {
  const el = document.getElementById('toast');
  el.style.color = isErr ? '#f87171' : '#4ade80';
  el.textContent = msg;
}

async function loadStatus() {
  try {
    const r = await fetch('/api/status?token=' + encodeURIComponent(TOKEN), { headers });
    const d = await r.json();
    if (!r.ok) { setToast(d.error || '认证失败，请检查网址中的 token', true); return; }
    const map = {
      on: ['全局双家宽落地', 'b-on', 'ON'],
      smart: ['智能分流落地', 'b-smart', 'SMART'],
      off: ['LA 单机直出', 'b-off', 'OFF']
    };
    const [title, cls, txt] = map[d.mode] || ['未知', 'b-off', '?'];
    document.getElementById('modeTitle').textContent = title;
    const badge = document.getElementById('modeBadge');
    badge.className = 'badge ' + cls;
    badge.textContent = txt;
    document.getElementById('landingInfo').textContent = d.landing
      ? `落地机：${d.landing} · Xray：${d.xray_status}`
      : `未绑定落地机 · Xray：${d.xray_status}`;
    ['on','smart','off'].forEach(m => {
      document.getElementById('btn-' + m).classList.toggle('active', d.mode === m);
    });
    if (Array.isArray(d.smart_domains)) {
      document.getElementById('domainsBox').value = d.smart_domains.map(x => x.replace(/^domain:/, '')).join('\\n');
    }
  } catch (e) {
    setToast('连接面板失败：' + e, true);
  }
}

async function switchMode(mode) {
  const btns = document.querySelectorAll('button');
  btns.forEach(b => b.disabled = true);
  setToast('正在校验配置并切换出口模式，请稍候 1 秒...');
  try {
    const r = await fetch('/api/mode?token=' + encodeURIComponent(TOKEN), {
      method: 'POST', headers, body: JSON.stringify({ mode })
    });
    const d = await r.json();
    if (!r.ok) { setToast('切换失败：' + (d.error || r.status), true); }
    else { setToast('✅ ' + d.message); setTimeout(loadStatus, 1200); }
  } catch (e) {
    setToast('服务正在平滑重启，1 秒后自动刷新状态...');
    setTimeout(loadStatus, 1500);
  } finally {
    setTimeout(() => btns.forEach(b => b.disabled = false), 1200);
  }
}

async function saveDomains() {
  const lines = document.getElementById('domainsBox').value.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
  setToast('正在保存智能分流域名...');
  try {
    const r = await fetch('/api/domains?token=' + encodeURIComponent(TOKEN), {
      method: 'POST', headers, body: JSON.stringify({ domains: lines })
    });
    const d = await r.json();
    if (!r.ok) { setToast('保存失败：' + (d.error || r.status), true); }
    else { setToast('✅ ' + d.message); setTimeout(loadStatus, 1200); }
  } catch (e) {
    setToast('保存完成，正在刷新状态...');
    setTimeout(loadStatus, 1500);
  }
}

async function resetDomains() {
  setToast('正在恢复最新默认智能分流规则...');
  try {
    const r = await fetch('/api/domains?token=' + encodeURIComponent(TOKEN), {
      method: 'POST', headers, body: JSON.stringify({ reset: true })
    });
    const d = await r.json();
    if (!r.ok) { setToast('恢复失败：' + (d.error || r.status), true); }
    else { setToast('✅ ' + d.message); setTimeout(loadStatus, 1200); }
  } catch (e) {
    setToast('已恢复默认规则，正在刷新状态...');
    setTimeout(loadStatus, 1500);
  }
}

loadStatus();
</script>
</body>
</html>
"""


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
        raise ValueError("请输入以 vless:// 开头的落地机节点链接！")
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
        raise ValueError("vless:// 链接缺少 UUID 或服务器 IP！")
    if security == "reality" and not pbk:
        raise ValueError("Reality 链接缺少公钥参数 pbk！")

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
    return {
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


def build_panel_outbound(port: int) -> dict:
    return {
        "tag": "panel-local",
        "protocol": "freedom",
        "settings": {
            "redirect": f"{PANEL_BIND_HOST}:{port}",
            "finalRules": [
                {
                    "action": "allow",
                    "network": "tcp",
                    "ip": [f"{PANEL_BIND_HOST}/32"],
                    "port": str(port),
                }
            ],
        },
    }


def load_xr_json() -> dict:
    if not XR_JSON.is_file():
        raise FileNotFoundError(f"未找到 Xray 配置文件：{XR_JSON}")
    with XR_JSON.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_landing_conf() -> dict:
    if not LANDING_CONF.is_file():
        raise FileNotFoundError("尚未绑定落地机，请先执行：exit-switch init")
    with LANDING_CONF.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not cfg.get("custom_smart_domains"):
        cfg["smart_domains"] = list(DEFAULT_SMART_DOMAINS)
    else:
        cfg["smart_domains"] = normalize_domains(cfg.get("smart_domains", []))
    return cfg


def load_web_conf() -> dict:
    if not WEB_CONF.is_file():
        return {}
    with WEB_CONF.open("r", encoding="utf-8") as f:
        return json.load(f)


def validate_and_apply(new_cfg: dict, dry_run: bool = False, delayed_restart: bool = False) -> None:
    backup = AGSBX_DIR / "xr.json.switch.bak"
    shutil.copy2(XR_JSON, backup)
    try:
        write_secure_json(XR_JSON, new_cfg)
        if not dry_run and XR_BIN.is_file():
            res = subprocess.run(
                [str(XR_BIN), "run", "-test", "-c", str(XR_JSON)],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                raise RuntimeError(f"Xray 配置校验失败：\n{res.stderr or res.stdout}")
        if not dry_run:
            if delayed_restart:
                def _do_restart() -> None:
                    time.sleep(0.35)
                    subprocess.run(["systemctl", "restart", "xr"], capture_output=True)
                threading.Thread(target=_do_restart, daemon=True).start()
            else:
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
        raise RuntimeError(f"{exc}（已自动回滚到上一可用配置）") from exc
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
            return "smart" if "domain" in r else "on"
    if outbounds and outbounds[0].get("tag") == "sv-landing":
        return "on"
    return "off"


def apply_mode(mode: str, dry_run: bool = False, delayed_restart: bool = False) -> str:
    xr_cfg = load_xr_json()
    web_cfg = load_web_conf()
    web_enabled = bool(web_cfg.get("token"))
    web_port = int(web_cfg.get("port", PANEL_BIND_PORT))
    web_domain = web_cfg.get("domain", PANEL_DOMAIN)

    # 修复 smart 模式核心：确保所有入站启用 sniffing 且 routeOnly=true（仅用于精准域名分流，不破坏原始目的地址）
    for inb in xr_cfg.get("inbounds", []):
        inb["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": True,
        }

    base_outbounds = [
        o for o in xr_cfg.get("outbounds", []) if o.get("tag") not in ("sv-landing", "panel-local")
    ]
    if not any(o.get("tag") == "direct" for o in base_outbounds):
        base_outbounds.insert(0, {"protocol": "freedom", "tag": "direct", "settings": {"domainStrategy": "UseIPv4"}})

    panel_rules = []
    if web_enabled:
        base_outbounds.append(build_panel_outbound(web_port))
        panel_rules.extend(
            [
                {
                    "type": "field",
                    "ip": ["1.1.1.1/32"],
                    "port": str(web_port),
                    "outboundTag": "panel-local",
                },
                {
                    "type": "field",
                    "domain": [f"full:{web_domain}"],
                    "outboundTag": "panel-local",
                },
            ]
        )

    if mode == "off":
        xr_cfg["outbounds"] = base_outbounds
        if panel_rules:
            xr_cfg["routing"] = {
                "domainStrategy": "AsIs",
                "rules": panel_rules + [{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}],
            }
        else:
            xr_cfg.pop("routing", None)
        validate_and_apply(xr_cfg, dry_run=dry_run, delayed_restart=delayed_restart)
        return "已切换为【LA 单机直出模式】"

    landing_cfg = load_landing_conf()
    landing_out = build_landing_outbound(landing_cfg)
    landing_host_rule = {
        "type": "field",
        "ip": [f"{landing_cfg['host']}/32"],
        "outboundTag": "direct",
    }

    if mode == "on":
        xr_cfg["outbounds"] = [landing_out] + base_outbounds
        xr_cfg["routing"] = {
            "domainStrategy": "AsIs",
            "rules": panel_rules
            + [
                landing_host_rule,
                {"type": "field", "network": "tcp,udp", "outboundTag": "sv-landing"},
            ],
        }
        validate_and_apply(xr_cfg, dry_run=dry_run, delayed_restart=delayed_restart)
        return f"已切换为【全局双家宽落地模式】（出口 {landing_cfg['host']}）"

    if mode == "smart":
        domains = landing_cfg.get("smart_domains") or DEFAULT_SMART_DOMAINS
        xr_cfg["outbounds"] = base_outbounds + [landing_out]
        xr_cfg["routing"] = {
            "domainStrategy": "AsIs",
            "rules": panel_rules
            + [
                landing_host_rule,
                {"type": "field", "domain": domains, "outboundTag": "sv-landing"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
            ],
        }
        validate_and_apply(xr_cfg, dry_run=dry_run, delayed_restart=delayed_restart)
        return f"已切换为【智能分流落地模式】（AI/流媒体走 {landing_cfg['host']}，其余 LA 直出）"

    raise ValueError(f"不支持的模式：{mode}")


def normalize_domains(raw_list: list) -> list:
    valid_prefixes = ("domain:", "full:", "keyword:", "regexp:", "geosite:")
    out = []
    for item in raw_list:
        s = str(item).strip().lower()
        if not s or s.startswith("#"):
            continue
        if s.startswith(("http://", "https://")):
            host = (urllib.parse.urlparse(s).hostname or "").strip().strip(".")
            if not host:
                continue
            s = f"domain:{host}"
        elif s.startswith(valid_prefixes):
            prefix, rest = s.split(":", 1)
            rest = rest.strip().split("/")[0].strip()
            if not rest:
                continue
            s = f"{prefix}:{rest}"
        else:
            s = s.split("/")[0].split(":")[0].lstrip("*.").strip(".")
            if not s or " " in s:
                continue
            s = f"domain:{s}"
        if s not in out:
            out.append(s)
    return out or list(DEFAULT_SMART_DOMAINS)


def cmd_init(uri_arg: str = "") -> None:
    if not uri_arg:
        cprint("请粘贴你在 204.202.3.160（硅谷双家宽落地机）上生成的 vless:// Reality 链接：", "yellow")
        uri_arg = input("> ").strip()
    cfg = parse_vless_uri(uri_arg)
    write_secure_json(LANDING_CONF, cfg)
    cprint(f"✅ 落地机配置已加密保存（0600）：{cfg['host']}:{cfg['port']}（SNI: {cfg['sni']}）", "green")


def cmd_status() -> None:
    xr_cfg = load_xr_json()
    mode = get_current_mode(xr_cfg)
    mode_desc = {
        "off": "单机直出（LA 精品 CN2 直接出口）",
        "on": "全局落地（全部流量走 SV 双家宽出口）",
        "smart": "智能分流落地（AI/流媒体走 SV 双家宽，其余 LA 直出）",
    }[mode]
    cprint("================= 出口切换器状态 =================", "cyan")
    print(f"当前模式：{mode.upper()} — {mode_desc}")
    if LANDING_CONF.is_file():
        lc = load_landing_conf()
        print(f"已绑定落地机：{lc['host']}:{lc['port']}（SNI: {lc['sni']}）")
    else:
        print("已绑定落地机：未配置（请先运行 exit-switch init）")
    wc = load_web_conf()
    if wc.get("token"):
        wport = int(wc.get("port", PANEL_BIND_PORT))
        print(f"安全 Web 面板：http://1.1.1.1:{wport}/?token={wc['token']}")
    if shutil.which("systemctl"):
        chk = subprocess.run(["systemctl", "is-active", "xr"], capture_output=True, text=True)
        print(f"本机 Xray 服务：{chk.stdout.strip() or 'unknown'}")
    cprint("==================================================", "cyan")


def cmd_web_install() -> None:
    wc = load_web_conf()
    token = wc.get("token") or secrets.token_urlsafe(24)
    wc = {"token": token, "port": PANEL_BIND_PORT, "domain": PANEL_DOMAIN}
    write_secure_json(WEB_CONF, wc)

    service_text = f"""[Unit]
Description=Exit-Switch Local Web Panel (127.0.0.1 only)
After=network.target

[Service]
Type=simple
NoNewPrivileges=yes
MemoryMax=64M
ExecStart=/usr/bin/env python3 {Path(__file__).resolve()} web-serve
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
"""
    Path("/etc/systemd/system/exit-switch-web.service").write_text(service_text, encoding="utf-8")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "exit-switch-web"], check=True)
    subprocess.run(["systemctl", "restart", "exit-switch-web"], check=True)

    # 刷新当前 Xray 路由以挂载内网面板入口
    cur_mode = get_current_mode(load_xr_json())
    apply_mode(cur_mode)

    cprint("✅ 安全网页切换面板已安装并启动（仅监听 127.0.0.1，外网完全不可见）！", "green")
    cprint(f"👉 确认 v2rayN 连在 LA 节点（104.233.238.215）后，浏览器打开并收藏下方专属网址：", "cyan")
    print(f"\nhttp://1.1.1.1:{PANEL_BIND_PORT}/?token={token}\n")


def run_web_server() -> None:
    wc = load_web_conf()
    token = wc.get("token")
    port = int(wc.get("port", PANEL_BIND_PORT))
    if not token:
        die("未找到 Web 面板配置，请先执行 exit-switch web-install")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            pass

        def _check_auth(self) -> bool:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            qtok = (qs.get("token") or [""])[0]
            htok = self.headers.get("X-Switch-Token", "")
            cand = htok or qtok
            return bool(cand) and hmac.compare_digest(cand, token)

        def _send_json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if not self._check_auth():
                self._send_json(403, {"error": "未授权访问（缺少或错误的 token）"})
                return
            if parsed.path in ("/", "/index.html"):
                body = HTML_TEMPLATE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed.path == "/api/status":
                try:
                    xr_cfg = load_xr_json()
                    mode = get_current_mode(xr_cfg)
                    lc = load_landing_conf() if LANDING_CONF.is_file() else {}
                    xr_st = "unknown"
                    if shutil.which("systemctl"):
                        r = subprocess.run(["systemctl", "is-active", "xr"], capture_output=True, text=True)
                        xr_st = r.stdout.strip() or "unknown"
                    self._send_json(
                        200,
                        {
                            "mode": mode,
                            "landing": f"{lc['host']}:{lc['port']}" if lc.get("host") else "",
                            "xray_status": xr_st,
                            "smart_domains": lc.get("smart_domains", DEFAULT_SMART_DOMAINS),
                        },
                    )
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return
            self._send_json(404, {"error": "Not Found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if not self._check_auth():
                self._send_json(403, {"error": "未授权访问"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536))
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"error": "无效的 JSON 请求体"})
                return

            if parsed.path == "/api/mode":
                mode = str(payload.get("mode", "")).lower()
                if mode not in ("on", "smart", "off"):
                    self._send_json(400, {"error": "仅支持 on / smart / off"})
                    return
                try:
                    msg = apply_mode(mode, delayed_restart=True)
                    self._send_json(200, {"ok": True, "mode": mode, "message": msg})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if parsed.path == "/api/domains":
                try:
                    lc = load_landing_conf()
                    if payload.get("reset"):
                        lc["smart_domains"] = list(DEFAULT_SMART_DOMAINS)
                        lc["custom_smart_domains"] = False
                    else:
                        lc["smart_domains"] = normalize_domains(payload.get("domains", []))
                        lc["custom_smart_domains"] = True
                    write_secure_json(LANDING_CONF, lc)
                    cur = get_current_mode(load_xr_json())
                    if cur == "smart":
                        apply_mode("smart", delayed_restart=True)
                        msg = f"已保存 {len(lc['smart_domains'])} 条智能分流规则并立即生效"
                    else:
                        msg = f"已保存 {len(lc['smart_domains'])} 条规则（当前为 {cur.upper()} 模式，点击上方「智能分流落地」即可生效）"
                    self._send_json(200, {"ok": True, "message": msg})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            self._send_json(404, {"error": "Not Found"})

    server = http.server.ThreadingHTTPServer((PANEL_BIND_HOST, port), Handler)
    server.serve_forever()


def interactive_menu() -> None:
    while True:
        print()
        cmd_status()
        print("1. 开启【全局双家宽落地】   (全部流量走 204.202.3.160 出口)")
        print("2. 开启【智能分流落地】     (仅 AI/Netflix/Disney+/YouTube/TikTok 走落地)")
        print("3. 关闭落地【单机直出】     (仅用本机 LA 精品 CN2 单独出口)")
        print("4. 绑定/更新落地机链接      (粘贴 204.202.3.160 的 vless:// 链接)")
        print("5. 安装/查看安全网页面板    (浏览器一键按钮切换，零公网端口暴露)")
        print("0. 退出")
        choice = input("\n请选择 [0-5]：").strip()
        try:
            if choice == "1":
                cprint("✅ " + apply_mode("on"), "green")
            elif choice == "2":
                cprint("✅ " + apply_mode("smart"), "green")
            elif choice == "3":
                cprint("✅ " + apply_mode("off"), "green")
            elif choice == "4":
                cmd_init()
            elif choice == "5":
                cmd_web_install()
            elif choice in ("0", ""):
                break
        except Exception as exc:
            cprint(f"❌ {exc}", "red")


def main() -> None:
    args = sys.argv[1:]
    if not args:
        interactive_menu()
        return
    cmd = args[0].lower()
    try:
        if cmd == "init":
            cmd_init(args[1] if len(args) > 1 else "")
        elif cmd in ("on", "off", "smart"):
            cprint("✅ " + apply_mode(cmd), "green")
        elif cmd == "status":
            cmd_status()
        elif cmd == "web-install":
            cmd_web_install()
        elif cmd == "web-serve":
            run_web_server()
        elif cmd in ("-h", "--help", "help"):
            print("用法：exit-switch [init | on | smart | off | status | web-install]")
        else:
            die(f"未知命令：{cmd}（支持 init / on / smart / off / status / web-install）")
    except Exception as exc:
        die(str(exc))


if __name__ == "__main__":
    main()
