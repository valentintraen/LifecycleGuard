import pytest
from django.db import OperationalError, connection


@pytest.mark.django_db
def test_ok_with_database(client):
    response = client.get("/health/")
    assert (response.status_code, response.content) == (200, b"ok")
    assert "no-store" in response["Cache-Control"]


def test_error_without_database(client, monkeypatch):
    def fail():
        raise OperationalError("connection to db.example.com refused")

    monkeypatch.setattr(connection, "cursor", fail)
    response = client.get("/health/")
    assert response.status_code == 503
    assert b"example.com" not in response.content
