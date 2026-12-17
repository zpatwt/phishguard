"""告警接入幂等、检索范围、处置状态机、一键拉黑与 P1 拓展。"""
from __future__ import annotations

from conftest import issue_token, login, make_alert, raw_conn, submit_alert


def _setup(client):
    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    h_bob = login(client, "bob")
    h_auditor = login(client, "auditor")
    t_alice = issue_token(client, h_alice, label="Alice 电脑")
    t_bob = issue_token(client, h_bob, label="Bob 电脑")
    return h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob


def test_alert_ingest_idempotency_and_validation(client):
    h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob = _setup(client)
    p1 = make_alert(t_alice["client_id"], 1)
    r = submit_alert(client, t_alice["token"], p1)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["deduplicated"] is False and body["status"] == "REPORTED"
    alert_id = body["id"]

    r2 = submit_alert(client, t_alice["token"], p1)
    assert r2.status_code == 200 and r2.json()["deduplicated"] is True and r2.json()["id"] == alert_id

    # client_id 与 Token 绑定不一致 → 403
    bad_client = make_alert("pg-dev-00000000", 2)
    assert submit_alert(client, t_alice["token"], bad_client).status_code == 403

    # 多余字段 → 422（Schema 二次校验）
    extra = make_alert(t_alice["client_id"], 3)
    extra["raw_body"] = "secret"
    assert submit_alert(client, t_alice["token"], extra).status_code == 422

    # risk_level=LOW 不允许上报 → 422
    low = make_alert(t_alice["client_id"], 4)
    low["verdict"]["risk_level"] = "LOW"
    assert submit_alert(client, t_alice["token"], low).status_code == 422

    # 员工只能看本人告警；看他人详情 404
    p_bob = make_alert(t_bob["client_id"], 10)
    r = submit_alert(client, t_bob["token"], p_bob)
    assert r.status_code == 201
    bob_alert = r.json()["id"]

    assert client.get("/api/v1/alerts", headers=h_alice).json()["total"] == 1
    assert client.get(f"/api/v1/alerts/{bob_alert}", headers=h_alice).status_code == 404
    assert client.patch(f"/api/v1/alerts/{bob_alert}/verdict", json={"action": "appeal"}, headers=h_alice).status_code == 404
    # 管理员与审计员可见全组织
    assert client.get("/api/v1/alerts", headers=h_admin).json()["total"] == 2
    assert client.get("/api/v1/alerts", headers=h_auditor).json()["total"] == 2
    assert client.get(f"/api/v1/alerts/{bob_alert}", headers=h_auditor).status_code == 200
    # 审计员不可处置；员工不可确认
    assert client.patch(f"/api/v1/alerts/{bob_alert}/verdict", json={"action": "confirm_malicious"}, headers=h_auditor).status_code == 403
    assert client.patch(f"/api/v1/alerts/{alert_id}/verdict", json={"action": "confirm_malicious"}, headers=h_alice).status_code == 403


def test_verdict_state_machine_and_blocklist(client):
    h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob = _setup(client)
    # A 与 B 同发件域（shared-phish.top），先均为 pending
    pa = make_alert(t_alice["client_id"], 1, sender_domain="shared-phish.top")
    pb = make_alert(t_bob["client_id"], 2, sender_domain="shared-phish.top")
    ra = submit_alert(client, t_alice["token"], pa)
    rb = submit_alert(client, t_bob["token"], pb)
    assert ra.status_code == 201 and rb.status_code == 201
    a_id, b_id = ra.json()["id"], rb.json()["id"]
    h_alice = login(client, "alice")

    # 员工申诉本人 pending 告警一次；重复申诉 409
    r = client.patch(f"/api/v1/alerts/{a_id}/verdict", json={"action": "appeal", "reason": "疑似误报"}, headers=h_alice)
    assert r.status_code == 200 and r.json()["verdict_status"] == "appealed"
    assert client.patch(f"/api/v1/alerts/{a_id}/verdict", json={"action": "appeal"}, headers=h_alice).status_code == 409
    # 审计员不可处置
    assert client.patch(f"/api/v1/alerts/{b_id}/verdict", json={"action": "false_positive"}, headers=h_auditor).status_code == 403
    # 管理员标记误报
    r = client.patch(f"/api/v1/alerts/{b_id}/verdict", json={"action": "false_positive", "reason": "合作方正常通知"}, headers=h_admin)
    assert r.status_code == 200 and r.json()["verdict_status"] == "false_positive"
    # 管理员对已申诉 A 一键拉黑（默认提取 sender_domain + 附件 sha256）
    r = client.patch(f"/api/v1/alerts/{a_id}/verdict", json={"action": "blocklist"}, headers=h_admin)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["verdict_status"] == "confirmed_malicious" and out["action"] == "blocklist"
    assert out["published_rule_version"] == "v1.0.1"
    # 被拉黑告警本身不回溯；当前无其他匹配的历史待处置告警（B 已 false_positive）
    assert out["retro_tagged_count"] == 0

    # 新规则版本包含发件域与附件 SHA256 黑名单
    pkg = client.get("/api/v1/rules", headers=h_admin).json()
    assert pkg["version"] == "v1.0.1"
    assert "shared-phish.top" in pkg["blacklists"]["sender_domains"]
    assert "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3" in pkg["blacklists"]["attachment_sha256"]
    # 告警详情显示已确认恶意；审计链有效且包含拉黑/发版事件
    a = client.get(f"/api/v1/alerts/{a_id}", headers=h_admin).json()
    assert a["verdict_status"] == "confirmed_malicious"

    # 显式指定指标拉黑 → 新版本 v1.0.2
    pc = make_alert(t_bob["client_id"], 3, sender_domain="other-phish.top")
    rc = submit_alert(client, t_bob["token"], pc)
    c_id = rc.json()["id"]
    r = client.patch(f"/api/v1/alerts/{c_id}/verdict",
                     json={"action": "blocklist", "blacklist_type": "sender_domain", "blacklist_value": "other-phish.top"},
                     headers=h_admin)
    assert r.status_code == 200 and r.json()["published_rule_version"] == "v1.0.2"
    # 非法黑名单值 → 422
    r = client.patch(f"/api/v1/alerts/{c_id}/verdict",
                     json={"action": "blocklist", "blacklist_type": "attachment_sha256", "blacklist_value": "xyz"},
                     headers=h_admin)
    assert r.status_code == 422

    # 员工查看本人告警详情/证据链
    detail = client.get(f"/api/v1/alerts/{a_id}", headers=h_alice).json()
    assert detail["verdict_status"] == "confirmed_malicious"
    assert len(detail["verdict"]["evidences"]) == 6
    assert detail["user_id"] == 3


def test_retroactive_retagging_p1_02(client):
    h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob = _setup(client)
    pa = make_alert(t_alice["client_id"], 1, sender_domain="campaign-x.top")
    pb = make_alert(t_bob["client_id"], 2, sender_domain="campaign-x.top")
    rd = make_alert(t_bob["client_id"], 3, sender_domain="campaign-x.top")
    # B 先被管理员标记误报 → 不应被回溯；D 待处置 → 应被回溯
    ra = submit_alert(client, t_alice["token"], pa)
    rb = submit_alert(client, t_bob["token"], pb)
    rd_res = submit_alert(client, t_bob["token"], rd)
    assert ra.status_code == 201 and rb.status_code == 201 and rd_res.status_code == 201
    b_id = rb.json()["id"]
    d_id = rd_res.json()["id"]
    client.patch(f"/api/v1/alerts/{b_id}/verdict", json={"action": "false_positive"}, headers=h_admin)

    r = client.patch(f"/api/v1/alerts/{ra.json()['id']}/verdict",
                     json={"action": "blocklist", "blacklist_type": "sender_domain", "blacklist_value": "campaign-x.top"},
                     headers=h_admin)
    assert r.status_code == 200
    out = r.json()
    assert out["retro_tagged_count"] == 1

    # 回溯标记只打给 D（B 已终判，不被标记）
    retro_list = client.get("/api/v1/alerts?retro_tagged=true", headers=h_admin).json()
    assert retro_list["total"] == 1 and retro_list["items"][0]["id"] == d_id
    assert retro_list["items"][0]["retro_tags"][0]["blacklist_value"] == "campaign-x.top"
    assert retro_list["items"][0]["retro_tags"][0]["blacklist_type"] == "sender_domain"
    b_detail = client.get(f"/api/v1/alerts/{b_id}", headers=h_admin).json()
    assert b_detail["retro_tags"] == []


def test_campaigns_overview_efficacy_p1(client):
    h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob = _setup(client)
    from app.db import today_str

    today = today_str()
    stats_payload = {"client_id": t_alice["client_id"], "date": today, "scanned_total": 10, "low": 8, "medium": 1, "high": 1}
    r = client.post("/api/v1/stats/daily", json=stats_payload, headers={"X-Agent-Token": t_alice["token"]})
    assert r.status_code == 200
    # 幂等覆盖更新
    stats_payload.update({"scanned_total": 12, "low": 10, "medium": 1, "high": 1})
    assert client.post("/api/v1/stats/daily", json=stats_payload, headers={"X-Agent-Token": t_alice["token"]}).status_code == 200
    # 总和不等 / 多余字段 / client_id 不一致
    assert client.post("/api/v1/stats/daily", json={**stats_payload, "scanned_total": 99}, headers={"X-Agent-Token": t_alice["token"]}).status_code == 422
    assert client.post("/api/v1/stats/daily", json={**stats_payload, "sender_domain": "x.top"}, headers={"X-Agent-Token": t_alice["token"]}).status_code == 422
    bad = {**stats_payload, "client_id": "pg-dev-00000000"}
    assert client.post("/api/v1/stats/daily", json=bad, headers={"X-Agent-Token": t_alice["token"]}).status_code == 403

    # 两名员工各上报一封同源告警
    ra = submit_alert(client, t_alice["token"], make_alert(t_alice["client_id"], 1, sender_domain="wave-1.top"))
    rb = submit_alert(client, t_bob["token"], make_alert(t_bob["client_id"], 2, sender_domain="wave-1.top"))
    assert ra.status_code == 201 and rb.status_code == 201

    ov_admin = client.get("/api/v1/stats/overview?include=campaigns", headers=h_admin).json()
    assert ov_admin["scope"] == "org"
    assert ov_admin["alerts_total"] == 2 and ov_admin["scanned_total"] == 12
    assert ov_admin["high_risk_ratio"] == 1.0
    assert len(ov_admin["trend_7d"]) == 7 and ov_admin["trend_7d"][-1]["date"] == today
    assert ov_admin["trend_7d"][-1]["alerts"] == 2 and ov_admin["trend_7d"][-1]["scanned"] == 12
    dims = {d["dimension"]: d["count"] for d in ov_admin["attack_dimension_distribution"]}
    assert len(dims) == 5 and all(v == 2 for v in dims.values())
    camps = ov_admin["campaigns"]
    assert len(camps) == 1 and camps[0]["alert_count"] == 2 and camps[0]["affected_users"] == 2

    # 员工视角：仅本人数据；战役只显示与本人相关的且不暴露其他受害者数量
    ov_alice = client.get("/api/v1/stats/overview?include=campaigns", headers=h_alice).json()
    assert ov_alice["scope"] == "self"
    assert ov_alice["alerts_total"] == 1 and ov_alice["scanned_total"] == 12
    assert len(ov_alice["campaigns"]) == 1 and ov_alice["campaigns"][0]["affected_users"] == 1
    assert len(ov_alice["campaigns"]) == 1 and ov_alice["campaigns"][0]["alert_count"] == 1

    # 确认恶意后规则效能统计（P1-03）
    alert_id = ra.json()["id"]
    assert client.patch(f"/api/v1/alerts/{alert_id}/verdict", json={"action": "confirm_malicious"}, headers=h_admin).status_code == 200
    eff = client.get("/api/v1/rules?include=efficacy", headers=h_admin).json()["efficacy"]
    by_id = {e["rule_id"]: e for e in eff}
    assert len(eff) == 21
    assert by_id["R-ATT-002"]["hits"] == 2 and by_id["R-ATT-002"]["confirmed_malicious"] == 1
    assert by_id["R-ATT-002"]["confirmed_malicious_rate"] == 1.0 and by_id["R-ATT-002"]["false_positive_rate"] == 0.0
    assert by_id["R-AUTH-001"]["hits"] == 2
    assert client.get("/api/v1/rules?include=efficacy", headers=h_auditor).status_code == 200
    assert client.get("/api/v1/rules?include=efficacy", headers=h_alice).status_code == 403

    # 空库/0 告警的分母处理：新应用无数据
    # （本测试中的比率已有数据；单独的 zero_denominator 测试见下）


def test_zero_denominator_overview(app, client):
    h_admin = login(client, "admin")
    ov = client.get("/api/v1/stats/overview", headers=h_admin).json()
    assert ov["alerts_total"] == 0 and ov["high_risk_ratio"] == 0.0
    assert ov["confirmed_malicious_rate"] == 0.0 and ov["false_positive_rate"] == 0.0
    assert len(ov["trend_7d"]) == 7 and all(x["scanned"] == 0 and x["alerts"] == 0 for x in ov["trend_7d"])
    assert all(d["count"] == 0 for d in ov["attack_dimension_distribution"])


def test_alert_list_sender_domain_substring_filter(client):
    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    t_alice = issue_token(client, h_alice, label="Alice 电脑")
    for idx, domain in enumerate(["c0rp-finance.xyz", "mail.c0rp-finance.xyz", "other-phish.top"], start=101):
        r = submit_alert(client, t_alice["token"], make_alert(t_alice["client_id"], idx, sender_domain=domain))
        assert r.status_code == 201, r.text

    r = client.get("/api/v1/alerts?sender_domain=finance", headers=h_admin)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    assert {it["mail_meta"]["sender_domain"] for it in body["items"]} == {"c0rp-finance.xyz", "mail.c0rp-finance.xyz"}
    # 大小写不敏感
    assert client.get("/api/v1/alerts?sender_domain=OTHER-PHISH", headers=h_admin).json()["total"] == 1
    # 不存在的关键字返回空
    assert client.get("/api/v1/alerts?sender_domain=no-such-domain", headers=h_admin).json()["total"] == 0


def test_verdict_admin_state_machine_and_input_validation(client):
    h_admin, h_alice, h_bob, h_auditor, t_alice, t_bob = _setup(client)
    r = submit_alert(client, t_alice["token"], make_alert(t_alice["client_id"], 20, sender_domain="sm-1.top"))
    aid = r.json()["id"]

    # 非法 action → 422（不再是 403）；多余字段 / reason 超长 → 422
    assert client.patch(f"/api/v1/alerts/{aid}/verdict", json={"action": "nope"}, headers=h_admin).status_code == 422
    assert client.patch(f"/api/v1/alerts/{aid}/verdict",
                        json={"action": "confirm_malicious", "extra": 1}, headers=h_admin).status_code == 422
    assert client.patch(f"/api/v1/alerts/{aid}/verdict",
                        json={"action": "confirm_malicious", "reason": "x" * 501}, headers=h_admin).status_code == 422

    # 终态不可反复改判
    assert client.patch(f"/api/v1/alerts/{aid}/verdict",
                        json={"action": "confirm_malicious"}, headers=h_admin).status_code == 200
    assert client.patch(f"/api/v1/alerts/{aid}/verdict",
                        json={"action": "false_positive"}, headers=h_admin).status_code == 409
    assert client.patch(f"/api/v1/alerts/{aid}/verdict",
                        json={"action": "confirm_malicious"}, headers=h_admin).status_code == 409

    # 拉黑后再拉黑：黑名单无新增 → 不重复发版
    r = client.patch(f"/api/v1/alerts/{aid}/verdict", json={"action": "blocklist"}, headers=h_admin)
    assert r.status_code == 200 and r.json()["published_rule_version"] == "v1.0.1"
    r2 = client.patch(f"/api/v1/alerts/{aid}/verdict", json={"action": "blocklist"}, headers=h_admin)
    assert r2.status_code == 200 and r2.json()["published_rule_version"] is None
    assert client.get("/api/v1/rules", headers=h_admin).json()["version"] == "v1.0.1"

    # 已标记误报的告警不可拉黑
    r = submit_alert(client, t_alice["token"], make_alert(t_alice["client_id"], 21, sender_domain="sm-2.top"))
    bid = r.json()["id"]
    assert client.patch(f"/api/v1/alerts/{bid}/verdict",
                        json={"action": "false_positive"}, headers=h_admin).status_code == 200
    assert client.patch(f"/api/v1/alerts/{bid}/verdict",
                        json={"action": "blocklist"}, headers=h_admin).status_code == 409
