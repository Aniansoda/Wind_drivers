#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""取 vivo/iQOO 开源内核源码的临时直链（令牌约 10 分钟有效）

用法:
    python3 tools/vivo_url.py <psid>          # 打印直链
    python3 tools/vivo_url.py --list          # 用仓库内 csv 列出全部 psid

CI 里每次运行都重新取一次，避免令牌过期。
"""
import csv
import json
import os
import sys
import urllib.request

API = 'https://opensource.vivo.com/api/project/getPubSourceDownloadUrl'
IDX = os.path.join(os.path.dirname(__file__), '..', 'docs', 'vivo_kernel_index.csv')


def fetch(psid):
    req = urllib.request.Request(
        API,
        data=('projectSourceId=%s' % psid).encode(),
        headers={
            'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'User-Agent': 'Mozilla/5.0',
        },
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read().decode('utf-8', 'replace'))
    url = d.get('data')
    if not url:
        raise SystemExit('psid=%s 取不到链接: %s' % (psid, d.get('msg')))
    return url


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] in ('-l', '--list'):
        with open(IDX, newline='', encoding='utf-8') as f:
            for r in csv.DictReader(f):
                print('%-10s psid=%-4s %-40s %s' %
                      (r['kernel'], r['psid'], r['tarball'], r['models'][:40]))
        return 0
    print(fetch(argv[1]))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
