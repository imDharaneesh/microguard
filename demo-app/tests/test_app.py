from conftest import login


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_login_unknown_user(client):
    assert client.post("/login", json={"user_id": 99}).status_code == 401


def test_list_own_invoices(client):
    login(client, 1)
    data = client.get("/invoices").get_json()
    assert {row["id"] for row in data} == {1, 2}


def test_get_own_invoice(client):
    login(client, 1)
    resp = client.get("/invoices/1")
    assert resp.status_code == 200
    assert resp.get_json()["customer"] == "Acme Corp"


def test_get_requires_login(client):
    assert client.get("/invoices/1").status_code == 401


def test_search_own_invoices(client):
    login(client, 1)
    data = client.get("/search?q=Acme").get_json()
    assert [row["id"] for row in data] == [1]


def test_owner_can_delete_invoice(client):
    login(client, 1)
    assert client.delete("/admin/invoices/2").status_code == 200
