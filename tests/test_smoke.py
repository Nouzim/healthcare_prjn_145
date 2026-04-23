from backend.app import app


def test_public_pages_load():
    app.config.update(TESTING=True)
    client = app.test_client()

    for path in ["/", "/about", "/login", "/register"]:
        response = client.get(path)
        assert response.status_code == 200


def test_setup_totp_requires_session():
    app.config.update(TESTING=True)
    client = app.test_client()

    response = client.get("/setup_totp", follow_redirects=False)
    assert response.status_code in (302, 303)
