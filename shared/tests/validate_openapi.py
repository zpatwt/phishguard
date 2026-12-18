#!/usr/bin/env python3
"""shared/openapi.yaml 结构校验：解析、$ref 解析、路径/操作数与契约一致。

运行：python3 shared/tests/validate_openapi.py
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OPENAPI = ROOT / "openapi.yaml"

EXPECTED_PATHS = {
    "/api/v1/auth/login",
    "/api/v1/tokens",
    "/api/v1/tokens/{id}",
    "/api/v1/users",
    "/api/v1/evaluation/report",
    "/api/v1/alerts",
    "/api/v1/alerts/{id}",
    "/api/v1/alerts/{id}/verdict",
    "/api/v1/stats/daily",
    "/api/v1/stats/overview",
    "/api/v1/rules/latest",
    "/api/v1/rules",
    "/api/v1/rules/history",
    "/api/v1/rules/rollback",
    "/api/v1/audit/logs",
    "/api/v1/audit/anchor",
    "/api/v1/audit/verify",
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}


def _resolve_pointer(doc, pointer: str):
    node = doc
    for part in pointer.lstrip("#/").split("/"):
        if part == "":
            continue
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[part]
    return node


def _check_ref(ref: str, doc: dict, base: Path) -> None:
    if "#" in ref:
        file_part, pointer = ref.split("#", 1)
    else:
        file_part, pointer = ref, ""
    if file_part:
        target_path = (base / file_part).resolve()
        assert target_path.exists(), f"外部 $ref 文件不存在: {ref}"
        target = json.loads(target_path.read_text(encoding="utf-8"))
    else:
        target = doc
    if pointer:
        _resolve_pointer(target, pointer)


def _walk_refs(node, doc: dict, base: Path) -> int:
    count = 0
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                _check_ref(v, doc, base)
                count += 1
            else:
                count += _walk_refs(v, doc, base)
    elif isinstance(node, list):
        for v in node:
            count += _walk_refs(v, doc, base)
    return count


def run_all() -> bool:
    doc = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    assert doc["openapi"].startswith("3.1"), doc["openapi"]
    assert doc["info"]["version"] == "1.0.1"
    paths = set(doc["paths"].keys())
    assert paths == EXPECTED_PATHS, paths ^ EXPECTED_PATHS
    operations = []
    for path, methods in doc["paths"].items():
        for method in methods:
            assert method in HTTP_METHODS, f"{path} 存在未知方法 {method}"
            op = methods[method]
            assert op.get("responses"), f"{path} {method} 缺少 responses"
            assert op.get("summary"), f"{path} {method} 缺少 summary"
            operations.append(f"{method.upper()} {path}")
    assert len(operations) == 20, f"操作数应为 20，实际 {len(operations)}"

    # 每个操作必须声明鉴权（login 显式公开）
    for path, methods in doc["paths"].items():
        for method, op in methods.items():
            if f"{method} {path}" == "post /api/v1/auth/login":
                assert op.get("security") == []
            else:
                assert op.get("security"), f"{path} {method} 缺少 security"

    refs = _walk_refs(doc, doc, ROOT)
    assert refs > 20, refs
    # 必需组件
    schemas = doc["components"]["schemas"]
    for name in ("Error", "AlertRecord", "StatsOverview", "RulesPackageWithEfficacy", "AuditVerifyResponse"):
        assert name in schemas, name
    assert {"bearerAuth", "agentToken"} <= set(doc["components"]["securitySchemes"])
    return True


if __name__ == "__main__":
    run_all()
    print("shared/openapi.yaml 校验通过：OpenAPI 3.1、17 个路径、20 个操作、全部 $ref 可解析")
