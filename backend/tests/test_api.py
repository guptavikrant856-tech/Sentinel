from conftest import login, register


def test_lab_scenarios_create_incidents_and_dashboard_matches_stored_data(admin):
    assert admin.post("/api/lab/baseline").status_code == 200
    r = admin.post("/api/lab/scenarios/failed_burst").json()
    assert r["events_created"] == 12 and r["incidents"] and r["max_risk"] >= 60
    real = admin.get("/api/dashboard/summary?range=7d&mode=real").json()
    demo = admin.get("/api/dashboard/summary?range=7d&mode=demo").json()
    assert real["kpis"]["total"] == 1  # only the admin's own sign-in; demo data stays separate
    assert demo["kpis"]["total"] > 100 and demo["kpis"]["failed"] >= 11
    assert sum(b["success"] + b["failed"] for b in demo["series"]) == demo["kpis"]["total"]
    assert sum(x["count"] for x in demo["risk_distribution"]) == demo["kpis"]["total"]
    assert demo["targeted_accounts"][0]["account"] == "alice.morgan@example.test"


def test_dashboard_is_empty_not_invented_without_data(admin):
    d = admin.get("/api/dashboard/summary?range=24h&mode=demo").json()
    assert d["kpis"] == {"total": 0, "failed": 0, "suspicious": 0, "high_risk_incidents": 0}
    assert d["recent_suspicious"] == [] and d["source_ips"] == []


def test_incident_status_changes_persist_and_are_audited(admin):
    admin.post("/api/lab/scenarios/failed_burst")
    inc = admin.get("/api/incidents?mode=demo").json()["items"][0]
    assert inc["status"] == "new"
    for status in ("investigating", "resolved", "false_positive"):
        r = admin.patch(f"/api/incidents/{inc['id']}/status", json={"status": status})
        assert r.status_code == 200 and r.json()["status"] == status
    assert admin.get(f"/api/incidents/{inc['id']}").json()["status"] == "false_positive"
    assert admin.patch(f"/api/incidents/{inc['id']}/status", json={"status": "banana"}).status_code == 422
    assert "incident.status" in [a["action"] for a in admin.get("/api/audit").json()["items"]]


def test_events_pagination_filter_and_detail(admin):
    admin.post("/api/lab/baseline")
    page = admin.get("/api/events?mode=demo&page=1&page_size=10&sort=risk&direction=desc").json()
    assert len(page["items"]) == 10 and page["total"] > 10
    assert page["items"][0]["risk_score"] >= page["items"][-1]["risk_score"]
    failed = admin.get("/api/events?mode=demo&result=failed").json()
    assert all(not e["success"] for e in failed["items"])
    detail = admin.get(f"/api/events/{page['items'][0]['id']}?mode=demo").json()
    assert "signals" in detail and "model" in detail
    assert "password" not in str(detail).lower()


def test_clear_demo_data_leaves_real_data(admin):
    admin.post("/api/lab/baseline")
    admin.delete("/api/lab/demo-data")
    assert admin.get("/api/events?mode=demo").json()["total"] == 0
    assert admin.get("/api/events?mode=real").json()["total"] == 1


def test_notifications_read_state_and_filters(admin):
    admin.post("/api/lab/scenarios/failed_burst")
    n = admin.get("/api/notifications?mode=demo").json()
    assert n["unread"] >= 1 and n["items"]
    admin.post("/api/notifications/read-all?mode=demo")
    assert admin.get("/api/notifications/unread-count?mode=demo").json()["unread"] == 0
    assert admin.get("/api/notifications?mode=demo&category=failures").json()["total"] >= 1


def test_device_revoke_and_unavailable_location_state(admin):
    devs = admin.get("/api/devices?mode=real").json()["items"]
    assert devs and devs[0]["trusted"] is True
    r = admin.post(f"/api/devices/{devs[0]['id']}/revoke")
    assert r.json()["revoked"] is True
    loc = admin.get("/api/locations?mode=real").json()
    assert loc["geo"]["configured"] is False and loc["points"] == []


def test_train_endpoint_and_settings_roundtrip(admin):
    r = admin.post("/api/ml/train", json={"source": "synthetic"})
    assert r.status_code == 200 and r.json()["data_source"] == "synthetic"
    st = admin.get("/api/ml/status").json()
    assert st["trained"] and st["data_source"] == "synthetic" and st["metrics"]["labelled"]


def test_security_headers_present(client):
    h = client.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert "default-src 'self'" in h["content-security-policy"]
