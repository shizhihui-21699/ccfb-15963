#!/usr/bin/env bash
# 轻量包装：本机已装 gradle，直接透传（无需下载 distribution）。
exec gradle "$@"
