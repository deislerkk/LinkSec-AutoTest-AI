#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 交付打包脚本（v3.9.0 make release 管线组件）
用法：python3 scripts/package.py [版本号，如 v3.9.0]
产物：LinkSec_AutoTest_AI_<版本>.zip（仓库根目录）
排除：.git、依赖与构建产物（node_modules/dist）、运行时数据（data/、*.db、*.log）、环境文件（.env*）
"""
import os
import sys
import zipfile

VERSION = sys.argv[1] if len(sys.argv) > 1 else 'dev'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, f'LinkSec_AutoTest_AI_{VERSION}.zip')

EXCLUDE_DIRS = {'.git', '__pycache__', 'data', '.venv', 'venv', 'dist', 'node_modules', '.scratch', '.playwright-cli'}
EXCLUDE_FILES = {'.env', '.env.test'}


def should_skip(path, is_dir):
    if is_dir:
        return os.path.basename(path) in EXCLUDE_DIRS
    name = os.path.basename(path)
    if name in EXCLUDE_FILES or name.endswith(('.db', '.sqlite3', '.pyc', '.log')):
        return True
    # v4.2.0：排除历史交付包（避免 zip 套 zip 无限膨胀）
    if name.startswith('LinkSec_AutoTest_AI_') and name.endswith('.zip'):
        return True
    return False


def main():
    count = 0
    with zipfile.ZipFile(OUT, 'w', zipfile.ZIP_DEFLATED) as z:
        for dp, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if not should_skip(os.path.join(dp, d), True)]
            for f in sorted(files):
                p = os.path.join(dp, f)
                if should_skip(p, False) or p == OUT:
                    continue
                z.write(p, os.path.relpath(p, ROOT))
                count += 1
    size = os.path.getsize(OUT)
    print(f'[package] {OUT} ({count} 个文件, {size:,} bytes)')


if __name__ == '__main__':
    main()
