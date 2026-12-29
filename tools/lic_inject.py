#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lic_inject.py —— 把授权串 + 校验密钥写进驱动/刷入器的编译预设

两种用法：
  1) 已有授权串（后台页面生成/导出）：
       export WIND_LIC_SECRET=<64位hex>      # 与后台 config.json 的 lic_secret 一致
       python3 tools/lic_inject.py --token "WD1-...."
  2) 直接向后台申请（CI 用）：
       python3 tools/lic_inject.py --api http://<服务器>:17860 \
              --api-token <后台 API token> --tier 3 --customer "张三"

产物（都不入库）：
  tools/flasher/jni/lic_preset.h   -> 刷入器编译期校验（到期拒绝刷入）

注意：驱动侧（wind.ko）的授权校验已移除，本工具不再生成
kernel/wind_lic_key.h；授权校验只保留在刷入器里。
"""
import argparse
import binascii
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 只给刷入器写预设；wind.ko 侧已不做授权校验，不再生成驱动头文件
F_HDR = os.path.join(ROOT, "tools", "flasher", "jni", "lic_preset.h")

LIC_H_TMPL = """/* 由 tools/lic_inject.py 生成，请勿手工编辑；此文件不入库。
 * key_id=%d  档位=%s  生效 %s  到期 %s
 */
#ifndef _WIND_LIC_KEY_H_
#define _WIND_LIC_KEY_H_

#define WIND_LIC_TOKEN "%s"
#define WIND_LIC_SECRET { %s }

#endif
"""

STUB_H = """/* 未注入授权（占位）：驱动会被拒绝加载，刷入器会拒绝刷入。
 * 需要正式发布时执行：
 *     python3 tools/lic_inject.py --token "WD1-..."
 */
#ifndef _WIND_LIC_KEY_H_
#define _WIND_LIC_KEY_H_

#define WIND_LIC_TOKEN ""
#define WIND_LIC_SECRET { %s }

#endif
"""


def b64u_dec(s):
    s = s.encode() if isinstance(s, str) else s
    return __import__("base64").urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def parse_token(token):
    """只做结构解析（没有密钥无法验签）"""
    import struct
    t = token.strip()
    if not t.startswith("WD1-") or len(t) != 52:
        raise SystemExit("授权串格式不对：应为 WD1- 加 48 字符")
    raw = b64u_dec(t[4:])
    if len(raw) != 36:
        raise SystemExit("授权串长度不对")
    magic, ver, tier, key_id, issue, expire, hwid, flags = struct.unpack(
        ">2sBBIIIIB3x", raw[:24])
    return {"ver": ver, "tier": tier, "key_id": key_id, "issue_ts": issue,
            "expire_ts": expire, "hwid_hash": hwid, "mac": raw[24:].hex()}


def verify(token, secret_hex, now=None):
    import struct
    info = parse_token(token)
    raw = b64u_dec(token[4:])
    want = hmac.new(bytes.fromhex(secret_hex), raw[:24], hashlib.sha256).digest()[:12]
    if not hmac.compare_digest(want, raw[24:]):
        return False, "签名不符"
    now = int(now if now is not None else time.time())
    if now < info["issue_ts"]:
        return False, "尚未生效"
    if now >= info["expire_ts"]:
        return False, "已到期"
    info["remaining_days"] = (info["expire_ts"] - now + 86399) // 86400
    return True, info


def fmt(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def write_headers(token, secret_hex, info):
    secret = ", ".join("0x%02x" % b for b in bytes.fromhex(secret_hex))
    if token:
        body = LIC_H_TMPL % (info["key_id"], info["tier"],
                             fmt(info["issue_ts"]), fmt(info["expire_ts"]),
                             token, secret)
    else:
        body = STUB_H % secret
    os.makedirs(os.path.dirname(F_HDR), exist_ok=True)
    with open(F_HDR, "w") as f:
        f.write(body)
    print("  ->", os.path.relpath(F_HDR, ROOT))


def http_json(url, data=None, token=None):
    hdr = {"Content-Type": "application/json"}
    if token:
        hdr["Authorization"] = "Bearer " + token
    req = urllib.request.Request(
        url, data=json.dumps(data).encode() if data is not None else None, headers=hdr)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", help="已有授权串 WD1-...")
    ap.add_argument("--secret-hex", default=os.environ.get("WIND_LIC_SECRET", ""),
                    help="32 字节校验密钥 hex（默认取环境变量 WIND_LIC_SECRET）")
    ap.add_argument("--api", help="后台地址，如 http://1.2.3.4:17860")
    ap.add_argument("--api-token", default=os.environ.get("WIND_LIC_API_TOKEN", ""),
                    help="后台 API token（默认取环境变量 WIND_LIC_API_TOKEN）")
    ap.add_argument("--tier", type=int, default=1, choices=[1, 3, 6, 12])
    ap.add_argument("--days", type=int, default=0, help="自定义天数，0=用档位")
    ap.add_argument("--customer", default="", help="客户/备注名")
    ap.add_argument("--hwid", default="", help="绑定设备码")
    ap.add_argument("--verify", help="只校验一个授权串后退出")
    ap.add_argument("--clear", action="store_true", help="写回未授权占位")
    ap.add_argument("--print", dest="dump", action="store_true", help="只打印不落盘")
    ap.add_argument("--emit", metavar="PATH", help="把授权串单独写入文件（CI 整批共用一张卡）")
    a = ap.parse_args()

    secret = (a.secret_hex or "").strip()
    if secret and len(secret) != 64:
        raise SystemExit("密钥应为 64 位 hex（32 字节）")

    if a.verify:
        if not secret:
            raise SystemExit("校验需要 --secret-hex 或 WIND_LIC_SECRET")
        ok, info = verify(a.verify, secret)
        if ok:
            print("有效 · key_id=%d 档位=%s 到期=%s 剩余=%d 天"
                  % (info["key_id"], info["tier"], fmt(info["expire_ts"]),
                     info["remaining_days"]))
        else:
            print("无效：", info)
        sys.exit(0 if ok else 1)

    if a.clear:
        write_headers("", secret or "00" * 32, None)
        print("已写回未授权占位")
        return

    token = (a.token or "").strip()
    if not token and a.api:
        if not a.api_token:
            raise SystemExit("调后台签发需要 --api-token 或 WIND_LIC_API_TOKEN")
        base = a.api.rstrip("/")
        print("向后台申请授权：", base)
        r = http_json(base + "/api/issue",
                      {"tier": a.tier, "days": a.days, "customer": a.customer,
                       "hwid": a.hwid, "note": "lic_inject"},
                      a.api_token)
        if not r.get("ok") or not r.get("keys"):
            raise SystemExit("签发失败：%s" % r)
        k = r["keys"][0]
        token = k["token"]
        print("  拿到授权 #%d 到期 %s" % (k["key_id"], k["expire_local"]))
    if not token:
        raise SystemExit("需要 --token 或 --api")

    info = parse_token(token)
    if a.emit:
        d = os.path.dirname(os.path.abspath(a.emit))
        if d:
            os.makedirs(d, exist_ok=True)
        with open(a.emit, "w") as f:
            f.write(token + "\n")
        print("授权串已写入", a.emit)
        return
    if a.dump:
        print("token:", token)
        print("key_id=%d 档位=%s 生效=%s 到期=%s"
              % (info["key_id"], info["tier"], fmt(info["issue_ts"]),
                 fmt(info["expire_ts"])))
        return
    print("落盘：")
    write_headers(token, secret or "00" * 32, info)
    print("\n提醒：tools/flasher/jni/lic_preset.h 不要提交到仓库。")
    if not secret:
        print("警告：没有给密钥，写入的是全 0 —— 刷入器会判定签名不符，只能用于联调。")


if __name__ == "__main__":
    main()
