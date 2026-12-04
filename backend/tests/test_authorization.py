from conftest import login, register


def test_unauthenticated_requests_are_rejected(client):
    for path in ("/api/dashboard/summary", "/api/incidents", "/api/settings", "/api/events"):
        assert client.get(path).status_code == 401


def test_normal_user_cannot_use_admin_apis(client):
    register(client)  # admin
    register(client, email="user@corp.test")
    login(client, email="user@corp.test")
    for path in ("/api/dashboard/summary", "/api/incidents", "/api/settings", "/api/ml/status", "/api/locations",
                 "/api/notifications", "/api/audit", "/api/lab/status"):
        assert client.get(path).status_code == 403, path
    assert client.put("/api/settings", json={"failed_threshold": 3}).status_code == 403
    assert client.post("/api/lab/scenarios/failed_burst").status_code == 403
    assert client.delete("/api/lab/demo-data").status_code == 403
    assert client.post("/api/ml/train", json={"source": "synthetic"}).status_code == 403


def test_user_sees_only_own_events_and_devices(client):
    register(client)
    login(client, ip="198.51.100.1")
    client.post("/api/auth/logout")
    client.cookies.clear()
    register(client, email="user@corp.test")
    login(client, email="user@corp.test", ip="198.51.100.2")
    events = client.get("/api/events").json()["items"]
    assert events and all(e["account"] == "user@corp.test" for e in events)
    assert all(d["account"] == "user@corp.test" for d in client.get("/api/devices").json()["items"])


def test_admin_can_change_settings_and_it_is_audited_and_validated(admin):
    r = admin.put("/api/settings", json={"failed_threshold": 4})
    assert r.status_code == 200 and r.json()["settings"]["failed_threshold"] == 4
    assert admin.put("/api/settings", json={"risk_medium_min": 90}).status_code == 422
    assert admin.put("/api/settings", json={"w_new_device": 999}).status_code == 422
    assert admin.put("/api/settings", json={"made_up": 1}).status_code == 422
    actions = [a["action"] for a in admin.get("/api/audit").json()["items"]]
    assert "settings.update" in actions
