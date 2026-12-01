# VPS 安全加固部署脚本集

本仓库收录经过完整安全审计与可靠性重构的代理部署脚本（全部修复命令注入、目录穿越、禁用 TLS 校验、清空宿主机防火墙/Docker 规则、覆盖 DNS 及硬编码行号损坏配置等漏洞），100% 兼容原版环境变量与交互菜单。

---

## 1. ArgoSBX 安全加固版（无交互多协议小钢炮）

- 脚本文件：[argosbx.sh](./argosbx.sh)
- 特性：三内核自动分配（Sing-box / Xray / Cloudflared-Argo）、本地直连 Cloudflare 官方 API 注册独立 WARP 密钥、独立防火墙自定义链、零 `.bashrc` 注入、全平台 IPv6 & Alpine 兼容。

### 一键部署示例
```bash
# 单协议 Vless-tcp-reality-enc（随机端口）
vlpt="" bash <(curl -fsSL https://raw.githubusercontent.com/Paul30028/vps/main/argosbx.sh)

# 多协议组合 + Hysteria2 跳跃端口 + WARP 出站 + 本地订阅
vlpt="" hypt="" hyjpt="20000-30000" warp="s4" sub="y" oap="y" bash <(curl -fsSL https://raw.githubusercontent.com/Paul30028/vps/main/argosbx.sh)

# 启用 Argo 临时隧道（自动联动开启 Vless-ws-enc）
argo="vwpt" bash <(curl -fsSL https://raw.githubusercontent.com/Paul30028/vps/main/argosbx.sh)
```

常用快捷命令（安装后重连 SSH 生效）：
- `agsbx list` / `ippz=4 agsbx list` / `ippz=6 agsbx list`：查看节点与订阅链接
- `agsbx status` / `agsbx res`：查看状态 / 重启全部已配置内核
- `<新变量组> agsbx rep`：重置协议组合
- `agsbx upx` / `agsbx ups` / `agsbx upa`：安全原子升级三大内核
- `agsbx del`：干净卸载（不影响宿主机原有防火墙与 Docker）

---

## 2. Sing-box-yg 安全加固版（五协议精装桶 · 纯 jq 原子重构）

- 脚本文件：[sb.sh](./sb.sh)
- 特性：支持 VLESS-Reality-Vision / VMess-WS(TLS)+Argo / Hysteria2 / TUIC-v5 / AnyTLS 五协议共存，全版本（1.10 / 1.11 / 1.12+）支持 6 通道域名分流与 IPv4/IPv6 优先级切换，纯 `jq` 原子修改并自动 `sing-box check` 预检。

### 一键安装
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Paul30028/vps/main/sb.sh)
```

安装完成后随时输入 `sb` 打开管理面板，同样兼容无交互管道快捷命令：
```bash
# 一键开启本地 IP 订阅
printf '3\n8\n1\n你的订阅密码\n' | sb

# 一键开启 Argo 临时隧道
printf '3\n3\n1\n1\n' | sb

# 一键开启 Argo 固定隧道
printf '3\n3\n2\n1\n你的固定Token\n你的固定域名\n' | sb

# 一键设置域名分流
printf '5\n2\n1\nopenai.com anthropic.com\n' | sb
```
