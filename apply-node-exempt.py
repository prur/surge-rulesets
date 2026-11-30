#!/usr/bin/env python3
"""apply-node-exempt.py — 把 node-exempt.json 的放行规则铺到**整支舰队**的 sing-box route。

问题：节点 route 里有 `{"rule_set":"geosite-cn","action":"reject"}`，而 geosite-cn 收录了
www.gstatic.com / ssl.gstatic.com / g0-g3.gstatic.com / *.googleapis.com 等 Google 前端与 API 域。
客户端把这些域送到节点走代理时，节点按名单直接 reject，客户端表现 `SSL_ERROR_SYSCALL`/秒断。

本脚本在 geosite-cn reject **之前**维持一条
`{"domain_suffix":[...],"action":"route","outbound":"direct"}`，让这些域正常从节点出去。

用法：
  python3 apply-node-exempt.py --verify                  # 只读巡检整支舰队
  python3 apply-node-exempt.py --apply                   # 幂等写入 + sing-box check + 重启
  python3 apply-node-exempt.py --apply --hosts dmit-annual,bandwagon
  python3 apply-node-exempt.py --rollback                # 移除本规则（按标记精确识别）

幂等/收敛：以"outbound=direct 且域列表含 gstatic.com"识别既有规则；
  内容不同 -> 原位规范化（不会叠加第二条）；位置不对 -> 移到 geosite-cn 之前。
顺序要求：先用本脚本铺节点，再 gen-mirror.py --push 收紧镜像（见 mirror-exempt.list 注释）。
"""
import base64
import json
import os
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
EXEMPT = os.path.join(ROOT, "node-exempt.json")
CONFIG = "/etc/sing-box/config.json"

# 会用到 geosite-cn reject 的代理出口机队（ssh alias）
DEFAULT_HOSTS = [
    "dmit-annual",
    "bandwagon",
    "rfc-jp",
    "po0-hk",
    "bero-kvm18257",
    "greencloud-sg",
    "gcp-us-node",
    "gcp-tw-node",
    "gcp-sg-node",
    "gcp-jp-node",
    "aaitr-jp",
]

REMOTE = r'''
import base64, json, os, shutil, subprocess, sys, tempfile, time
mode, cfg, rule_b64 = sys.argv[1], sys.argv[2], sys.argv[3]
canonical = json.loads(base64.b64decode(rule_b64).decode("utf-8"))
try:
    c = json.load(open(cfg))
except FileNotFoundError:
    print("NO_CONFIG"); sys.exit(0)
rules = c.get("route", {}).get("rules", [])

def rs_list(v):
    if isinstance(v, list):
        return v
    return [v] if isinstance(v, str) else []

def find_logical_geosite(rule_list):
    for i, r in enumerate(rule_list):
        if r.get("type") == "logical" and r.get("mode", "and") == "and" and r.get("action") == "reject":
            subs = r.get("rules", [])
            has_cn = any("geosite-cn" in rs_list(sr.get("rule_set")) and not sr.get("invert") for sr in subs)
            if has_cn:
                inv_tags = []
                for sr in subs:
                    if sr.get("invert"):
                        inv_tags.extend(rs_list(sr.get("rule_set")))
                return i, inv_tags
    return None, []

geosite_idx = next((i for i, r in enumerate(rules) if r.get("rule_set") == "geosite-cn"), None)
logical_idx, route_pre_tags = find_logical_geosite(rules)

if geosite_idx is None and logical_idx is not None:
    # resip-carpool-ops 等托管节点：route/dns 使用 logical (!pre-allow && geosite-cn) + 离线 .srs，
    # 绝不直接裸改 config.json（会破坏 9 阶段防 DNS-Rebinding 顺序、expected.json 基线与 AIDE）。
    dns_rules = c.get("dns", {}).get("rules", [])
    dns_has_flat_cn = any("geosite-cn" in rs_list(r.get("rule_set")) and r.get("action") == "reject" for r in dns_rules)
    dns_log_idx, dns_pre_tags = find_logical_geosite(dns_rules)
    if dns_has_flat_cn:
        effective_tags = []
    elif dns_log_idx is not None:
        effective_tags = [t for t in route_pre_tags if t in set(dns_pre_tags)]
    else:
        effective_tags = list(route_pre_tags)

    rs_map = {rs.get("tag"): rs.get("path") for rs in c.get("route", {}).get("rule_set", []) if rs.get("tag")}
    sb_bin = shutil.which("sing-box") or "/usr/local/bin/sing-box"
    doms, suffs = set(), set()
    missing = []
    if not os.path.isfile(sb_bin):
        print("MANAGED_NO_SING_BOX"); sys.exit(1)
    with tempfile.TemporaryDirectory(prefix="node-exempt-chk-") as td:
        for tag in effective_tags:
            srs_path = rs_map.get(tag)
            if not srs_path or not os.path.isfile(srs_path):
                continue
            out_json = os.path.join(td, f"{tag}.json")
            p = subprocess.run([sb_bin, "rule-set", "decompile", srs_path, "-o", out_json], capture_output=True, text=True)
            if p.returncode != 0:
                continue
            doc = json.load(open(out_json))
            for rr in doc.get("rules", []):
                for k, target in (("domain", doms), ("domain_suffix", suffs)):
                    v = rr.get(k, [])
                    target.update([v] if isinstance(v, str) else v)
    for req in canonical.get("domain", []):
        ok = req in doms or req in suffs or any(req.endswith("." + s) for s in suffs)
        if not ok:
            missing.append(req)
    for req in canonical.get("domain_suffix", []):
        ok = req in suffs or any(req.endswith("." + s) for s in suffs)
        if not ok:
            missing.append(req)
    if mode == "rollback":
        print("MANAGED_REQUIRES_RESIP_SOP:rollback_unsupported_on_managed_host")
        sys.exit(0)
    if not missing:
        print("PRESENT_OK_PREALLOW_SRS" if mode == "verify" else "MANAGED_OK_PREALLOW_SRS")
        sys.exit(0)
    prefix = "ABSENT_PREALLOW_SRS" if mode == "verify" else "MANAGED_REQUIRES_RESIP_SOP"
    print(f"{prefix}:" + ",".join(missing))
    sys.exit(0)

# 含 socks-in (如 sub2api 内部入站) 的节点：仅对常规代理入站放行，防止 socks-in 绕过 post-resolve SSRF 防护
inbound_tags = [ib.get("tag") for ib in c.get("inbounds", []) if ib.get("tag")]
effective = dict(canonical)
if "socks-in" in inbound_tags:
    proxy_inbounds = [t for t in inbound_tags if t != "socks-in"]
    if proxy_inbounds:
        effective["inbound"] = proxy_inbounds

def is_marker(r):
    vals = list(r.get("domain", [])) + list(r.get("domain_suffix", []))
    return r.get("outbound") == "direct" and any(v == "gstatic.com" or v.endswith(".gstatic.com") for v in vals)

def backup_cfg(path):
    st = os.stat(path)
    bak = path + ".bak-%d" % int(time.time())
    shutil.copy2(path, bak)
    try:
        os.chown(bak, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.chmod(bak, st.st_mode & 0o7777)

idx = next((i for i, r in enumerate(rules) if is_marker(r)), None)

if mode == "verify":
    if geosite_idx is None:
        print("NO_GEOSITE"); sys.exit(0)
    if idx is None:
        print("ABSENT"); sys.exit(0)
    if idx >= geosite_idx:
        print("PRESENT_WRONG_POSITION"); sys.exit(0)
    print("PRESENT_OK" if rules[idx] == effective else "PRESENT_DRIFT"); sys.exit(0)

if geosite_idx is None:
    print("NO_GEOSITE"); sys.exit(1)

if mode == "rollback":
    if idx is None:
        print("ABSENT"); sys.exit(0)
    backup_cfg(cfg)
    rules.pop(idx)
    json.dump(c, open(cfg, "w"), indent=2, ensure_ascii=False)
    print("ROLLED_BACK_AT", idx); sys.exit(0)

if idx is not None and idx < geosite_idx and rules[idx] == effective:
    print("ALREADY"); sys.exit(0)

backup_cfg(cfg)
if idx is None:
    rules.insert(geosite_idx, effective); print("INSERTED_AT", geosite_idx)
else:
    rules.pop(idx)
    # 重新定位 geosite-cn（删除后下标可能变化）
    geosite_idx = next(i for i, r in enumerate(rules) if r.get("rule_set") == "geosite-cn")
    rules.insert(geosite_idx, effective); print("NORMALIZED_AT", geosite_idx)
json.dump(c, open(cfg, "w"), indent=2, ensure_ascii=False)
'''


def sh(host, cmd, input_text=None, timeout=150):
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", host, cmd],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def main():
    args = sys.argv[1:]
    mode = "verify"
    if "--apply" in args:
        mode = "apply"
    elif "--rollback" in args:
        mode = "rollback"
    hosts = DEFAULT_HOSTS
    for i, a in enumerate(args):
        if a == "--hosts" and i + 1 < len(args):
            hosts = [h.strip() for h in args[i + 1].split(",") if h.strip()]

    canonical = json.load(open(EXEMPT, encoding="utf-8"))["rule"]
    rule_json = json.dumps(canonical, separators=(",", ":"), sort_keys=True)
    rule_b64 = base64.b64encode(rule_json.encode("utf-8")).decode("ascii")
    sudo_prefix = 'SUDO=$([ "$(id -u)" -eq 0 ] && echo "" || echo "sudo -n");'
    rc = 0
    for host in hosts:
        try:
            remote_cmd = (
                f"{sudo_prefix} $SUDO python3 - "
                f"{shlex.quote(mode)} {shlex.quote(CONFIG)} {shlex.quote(rule_b64)}"
            )
            run = sh(host, remote_cmd, input_text=REMOTE)
            if run.returncode != 0 and not run.stdout.strip():
                print(f"{host:16s} SSH_FAIL {run.stderr.strip()[:80]}")
                rc = 1
                continue
            out = run.stdout.strip()
            state = out.splitlines()[-1] if out else "NO_OUTPUT"
            if mode != "verify" and state.split()[0] in ("INSERTED_AT", "NORMALIZED_AT", "ROLLED_BACK_AT"):
                chk = sh(host, f"{sudo_prefix} $SUDO sing-box check -c {CONFIG} && echo CHECK_OK")
                if "CHECK_OK" not in chk.stdout:
                    print(f"{host:16s} {state:22s} CHECK_FAILED {chk.stderr.strip()[-120:]}")
                    rc = 1
                    continue
                rst = sh(host, f"{sudo_prefix} $SUDO systemctl restart sing-box; sleep 2; $SUDO systemctl is-active sing-box")
                active = rst.stdout.strip().splitlines()[-1] if rst.stdout.strip() else "?"
                print(f"{host:16s} {state:22s} restart={'ok' if active == 'active' else 'FAIL(' + active + ')'}")
                if active != "active":
                    rc = 1
            else:
                print(f"{host:16s} {state}")
                # NO_GEOSITE = 该机没有 geosite-cn reject，不需要本规则，非故障
                head = state.split()[0].split(":")[0]
                if head in ("NO_OUTPUT", "ABSENT", "PRESENT_WRONG_POSITION", "PRESENT_DRIFT",
                            "ABSENT_PREALLOW_SRS", "MANAGED_REQUIRES_RESIP_SOP", "MANAGED_NO_SING_BOX"):
                    rc = 1
        except Exception as e:
            print(f"{host:16s} ERROR {type(e).__name__}: {e}")
            rc = 1
    sys.exit(rc)


if __name__ == "__main__":
    main()
