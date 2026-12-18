"""PhishGuard 客户端 Agent（D4 实现）。

红线：邮件正文、主题原文/哈希、真实明文邮箱、原始附件及原文件名仅在内存中处理，
不落盘、不写日志、不上传；本地 SQLite 只存元数据、定位映射、脱敏载荷与计数。
"""
from __future__ import annotations

__version__ = "1.0.1"
