import os
import sqlite3
import importlib

import pytest

backend_app = importlib.import_module("backend.app")
backend_database = importlib.import_module("backend.database")
backend_security = importlib.import_module("backend.security")


@pytest.fixture()
def temp_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_database.db"

    def get_test_db():
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr(backend_database, "get_db", get_test_db)
    monkeypatch.setattr(backend_app, "get_db", get_test_db)
    backend_app.create_tables()
    backend_app.ensure_schema_updates()
    backend_security.LOGIN_ATTEMPTS.clear()
    backend_app.app.config.update(TESTING=True)

    yield db_path


@pytest.fixture()
def client(temp_db):
    return backend_app.app.test_client()