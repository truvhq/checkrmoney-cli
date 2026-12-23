"""Tests for revoking the session on logout."""

import time

import httpx
import pytest

from money_cli.auth import oauth
from money_cli.config.settings import set_client_credentials, set_tokens

SERVER = "https://api.example.test"


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHECKRMONEY_CONFIG_DIR", str(tmp_path))


@pytest.fixture()
def posts(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append({"url": str(request.url), **dict(httpx.QueryParams(request.content.decode()))})
        return httpx.Response(200)

    real_client = httpx.Client
    monkeypatch.setattr(
        oauth.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs)
    )
    return sent


def test_logout_revokes_the_refresh_token_and_then_the_access_token(posts: list[dict]) -> None:
    set_client_credentials("client-1", "secret-1")
    set_tokens(access_token="access-1", refresh_token="refresh-1", expires_at=int(time.time()) - 100)

    oauth.revoke_token(SERVER)

    assert [(post["token"], post["token_type_hint"]) for post in posts] == [
        ("refresh-1", "refresh_token"),
        ("access-1", "access_token"),
    ]
    assert all(post["url"] == f"{SERVER}/revoke" and post["client_secret"] == "secret-1" for post in posts)


def test_logout_without_stored_tokens_sends_nothing(posts: list[dict]) -> None:
    set_client_credentials("client-1", "secret-1")

    oauth.revoke_token(SERVER)

    assert posts == []
