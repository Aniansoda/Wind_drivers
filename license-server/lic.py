# -*- coding: utf-8 -*-
"""wind 授权串：生成 / 解析 / 校验（服务端与工具共用）"""
import base64, binascii, hashlib, hmac, struct

TIERS = {1: (30, "1 个月"), 3: (90, "3 个月"), 6: (180, "6 个月"), 12: (365, "12 个月")}
PREFIX = "WD1-"
PAYLOAD_LEN = 24
MAC_LEN = 12
PAYLOAD_FMT = ">2sBBIIIIB3x"   # magic, ver, tier, key_id, issue, expire, hwid_hash, flags = 24B


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_dec(s):
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def mac(secret, payload):
    return hmac.new(secret, payload, hashlib.sha256).digest()[:MAC_LEN]


def build_token(secret, key_id, issue_ts, expire_ts, tier, hwid_hash=0, flags=0):
    payload = struct.pack(PAYLOAD_FMT, b"W1", 1, int(tier), int(key_id),
                          int(issue_ts), int(expire_ts), int(hwid_hash) & 0xFFFFFFFF,
                          int(flags) & 0xFF)
    assert len(payload) == PAYLOAD_LEN, len(payload)
    return PREFIX + b64u(payload + mac(secret, payload))


def parse_token(secret, token, now=None):
    """返回 dict；有效返回带 valid=True"""
    out = {"valid": False, "reason": ""}
    token = (token or "").strip()
    if not token.startswith(PREFIX):
        out["reason"] = "格式错误"
        return out
    try:
        raw = b64u_dec(token[len(PREFIX):])
    except (binascii.Error, ValueError):
        out["reason"] = "编码错误"
        return out
    if len(raw) != PAYLOAD_LEN + MAC_LEN:
        out["reason"] = "长度错误"
        return out
    payload, got = raw[:PAYLOAD_LEN], raw[PAYLOAD_LEN:]
    magic, ver, tier, key_id, issue, expire, hwid, flags = struct.unpack(PAYLOAD_FMT, payload)
    out.update(key_id=key_id, issue_ts=issue, expire_ts=expire, tier=tier,
               hwid_hash=hwid, flags=flags, ver=ver)
    if magic != b"W1" or ver != 1:
        out["reason"] = "版本不符"
        return out
    if not hmac.compare_digest(got, mac(secret, payload)):
        out["reason"] = "签名无效"
        return out
    now = int(now if now is not None else __import__("time").time())
    if now < issue:
        out["reason"] = "尚未生效"
        return out
    if now >= expire:
        out["reason"] = "授权已到期"
        return out
    out["valid"] = True
    out["remaining_days"] = (expire - now + 86399) // 86400
    return out


def hwid_hash(s):
    return binascii.crc32((s or "").encode()) & 0xFFFFFFFF
