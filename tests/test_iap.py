import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

import httpx2
import pytest
pytest.importorskip("filelock")
Credentials = pytest.importorskip("google.oauth2.credentials").Credentials

from conftest import SignInGateway, StubGateway, connected, data
from litellm_admin_mcp.config import Config
from litellm_admin_mcp.gateway import AdminError, Gateway
from litellm_admin_mcp.iap import IAPAuth
from litellm_admin_mcp.server import create_http_app
from litellm_admin_mcp.signin import request_json
from test_signin import Browser, after_sign_in


GATEWAY = "https://gateway.example.com"
CLIENT_ID = "desktop.apps.googleusercontent.com"


@pytest.fixture
def iap(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    client_file = tmp_path / "client.json"
    client_file.write_text(json.dumps({"installed": {
        "client_id": CLIENT_ID, "client_secret": "desktop-secret",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }}))
    return IAPAuth(GATEWAY, str(client_file))


def credentials(*, expired=False, id_token="google-id-token"):
    return Credentials("google-access-token", refresh_token="google-refresh-token",
        token_uri="https://oauth2.googleapis.com/token", client_id=CLIENT_ID,
        client_secret="desktop-secret", scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"], id_token=id_token,
        expiry=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=-10 if expired else 3600))


async def test_mcp_reads_keep_the_litellm_key_and_add_iap_to_every_gateway_request(iap):
    iap.save(credentials())
    stub = StubGateway()
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(stub.handle)) as client:
        config = Config(GATEWAY, api_key="alice-admin", read_only=True, iap_oauth_client_file=iap.client_file)
        async with Gateway(config, client) as gateway:
            async with connected(gateway) as session:
                assert "list_keys" in {t.name for t in (await session.list_tools()).tools}
                data(await session.call_tool("list_keys", {}))
        assert client.event_hooks["request"] == []
        assert client.event_hooks["response"] == []
    assert stub.requests
    assert all(r.headers["Proxy-Authorization"] == "Bearer google-id-token" for r in stub.requests)
    assert all(r.headers["Authorization"] == "Bearer alice-admin" for r in stub.requests)
    assert not stub.writes


@pytest.mark.parametrize("method,path", [("GET", "/.well-known/litellm-cli-auth"),
    ("POST", "/register"), ("POST", "/token"), ("POST", "/revoke")])
async def test_signin_http_requests_use_same_iap_hooks(iap, method, path):
    iap.save(credentials())
    seen = []
    def handle(request):
        seen.append(request)
        return httpx2.Response(200, json={"ok": True})
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle)) as client:
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client):
            await request_json(client, method, GATEWAY + path, "test")
    assert seen[0].headers["Proxy-Authorization"] == "Bearer google-id-token"
    assert "authorization" not in seen[0].headers


async def test_refresh_is_single_flight_and_persisted(iap, monkeypatch):
    iap.save(credentials(expired=True))
    refreshed = []
    def refresh(self, request):
        refreshed.append(self.refresh_token)
        time.sleep(.02)
        self.token = "renewed-access-token"
        self._id_token = "renewed-id-token"
        self.expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=1)
    monkeypatch.setattr(Credentials, "refresh", refresh)
    requests = [httpx2.Request("GET", GATEWAY + "/user/info") for _ in range(8)]
    await asyncio.gather(*(iap.authorize(request) for request in requests))
    assert refreshed == ["google-refresh-token"]
    assert {r.headers["Proxy-Authorization"] for r in requests} == {"Bearer renewed-id-token"}
    later = IAPAuth(GATEWAY, iap.client_file)
    await later.authorize(httpx2.Request("GET", GATEWAY))
    assert len(refreshed) == 1


@pytest.mark.parametrize("target", ["https://elsewhere.example.com", "http://gateway.example.com", "https://gateway.example.com:444"])
async def test_iap_token_never_leaves_gateway_origin(iap, target):
    iap.save(credentials())
    request = httpx2.Request("GET", target)
    with pytest.raises(AdminError, match="origin"):
        await iap.authorize(request)
    assert "proxy-authorization" not in request.headers


@pytest.mark.parametrize("status", [302, 401, 403])
async def test_iap_rejection_is_not_a_litellm_auth_failure_and_is_not_retried(iap, status):
    iap.save(credentials())
    seen = []
    def handle(request):
        seen.append(request)
        return httpx2.Response(status, headers={"x-goog-iap-generated-response": "true",
            "location": "https://accounts.google.com/secret-query"}, text="private response")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle)) as client:
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client) as gateway:
            with pytest.raises(AdminError, match="IAP") as error:
                await gateway._request("POST", "/key/generate", "admin-key")
    assert error.value.status == 503
    assert "private response" not in str(error.value)
    assert len(seen) == 1


async def test_missing_login_fails_before_the_gateway_request(iap):
    request = httpx2.Request("GET", GATEWAY)
    with pytest.raises(AdminError, match="iap-login") as error:
        await iap.authorize(request)
    assert error.value.status == 503
    assert "proxy-authorization" not in request.headers


async def test_refresh_errors_do_not_leak_secrets_or_erase_saved_login(iap, monkeypatch):
    iap.save(credentials(expired=True))
    def refresh(self, request):
        raise RuntimeError("secret refresh token")
    monkeypatch.setattr(Credentials, "refresh", refresh)
    with pytest.raises(AdminError, match="iap-login") as error:
        await iap.authorize(httpx2.Request("POST", GATEWAY + "/key/generate"))
    assert "secret refresh token" not in str(error.value)
    assert iap.path.exists()


def test_store_is_private_and_isolated_by_gateway_and_oauth_client(iap):
    iap.save(credentials())
    assert stat.S_IMODE(iap.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(iap.path.parent.stat().st_mode) == 0o700
    assert IAPAuth("https://other.example.com", iap.client_file).path != iap.path
    before = iap.path
    config = json.loads(Path(iap.client_file).read_text())
    config["installed"]["client_id"] = "other.apps.googleusercontent.com"
    Path(iap.client_file).write_text(json.dumps(config))
    assert IAPAuth(GATEWAY, iap.client_file).path != before


def test_login_uses_google_pkce_loopback_flow(iap, monkeypatch):
    from google_auth_oauthlib.flow import InstalledAppFlow
    calls = {}
    class Flow:
        class Session:
            def request(self, *args, **kwargs):
                pass
        oauth2session = Session()
        def run_local_server(self, **kwargs):
            calls["run"] = kwargs
            return credentials()
    def create(config, scopes, **kwargs):
        calls.update(config=config, scopes=scopes, create=kwargs)
        return Flow()
    monkeypatch.setattr(InstalledAppFlow, "from_client_config", create)
    assert "Signed in" in iap.login()
    assert calls["create"]["autogenerate_code_verifier"] is True
    assert set(calls["scopes"]) == {"openid", "https://www.googleapis.com/auth/userinfo.email"}
    assert calls["run"]["host"] == "127.0.0.1" and calls["run"]["port"] == 0
    assert calls["run"]["timeout_seconds"] == 300
    assert calls["run"]["access_type"] == "offline"
    assert calls["config"]["installed"]["token_uri"] == "https://oauth2.googleapis.com/token"
    assert iap.path.exists()


async def test_logout_removes_only_google_login_and_running_provider_observes_it(iap):
    iap.save(credentials())
    await iap.authorize(httpx2.Request("GET", GATEWAY))
    assert "local" in iap.logout().lower()
    assert not iap.path.exists()
    with pytest.raises(AdminError, match="iap-login"):
        await iap.authorize(httpx2.Request("GET", GATEWAY))


def test_user_iap_credentials_cannot_be_shared_by_hosted_http_server(iap):
    with pytest.raises(ValueError, match="stdio"):
        create_http_app(Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file)))


def test_config_reads_iap_file_and_requires_https(monkeypatch):
    monkeypatch.setenv("LITELLM_BASE_URL", GATEWAY)
    monkeypatch.setenv("LITELLM_IAP_OAUTH_CLIENT_FILE", "/private/client.json")
    assert Config.read().iap_oauth_client_file == "/private/client.json"
    with pytest.raises(ValueError, match="HTTPS"):
        Config("http://localhost:4000", iap_oauth_client_file="/private/client.json")


async def test_real_google_refresh_transport_is_bounded_and_keeps_both_headers(iap, monkeypatch):
    import requests
    iap.save(credentials(expired=True))
    calls = []
    def request(self, method, url, **kwargs):
        calls.append((method, url, kwargs))
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"access_token": "fresh-access", "id_token": "fresh-id",
            "token_type": "Bearer", "expires_in": 3600}).encode()
        return response
    monkeypatch.setattr(requests.Session, "request", request)
    outgoing = httpx2.Request("GET", GATEWAY, headers={"Authorization": "Bearer alice-admin"})
    await iap.authorize(outgoing)
    assert outgoing.headers["Authorization"] == "Bearer alice-admin"
    assert outgoing.headers["Proxy-Authorization"] == "Bearer fresh-id"
    assert len(calls) == 1 and calls[0][1] == "https://oauth2.googleapis.com/token"
    assert calls[0][2]["timeout"] == 30 and calls[0][2]["allow_redirects"] is False


def test_google_login_runs_actual_pkce_callback_and_code_exchange(iap, monkeypatch):
    import requests
    import webbrowser
    auth, exchange, browsers = [], [], []
    def open_browser(url, **kwargs):
        params = parse_qs(urlsplit(url).query)
        auth.append(params)
        target = params["redirect_uri"][0] + "?" + urlencode({"state": params["state"][0], "code": "test-code"})
        def complete():
            with urlopen(target, timeout=5) as response:
                response.read()
        browser = threading.Thread(target=complete)
        browsers.append(browser)
        browser.start()
    class BrowserController:
        open = staticmethod(open_browser)
    monkeypatch.setattr(webbrowser, "get", lambda *a, **kw: BrowserController())
    def request(self, method, url, **kwargs):
        exchange.append((url, kwargs))
        response = requests.Response()
        response.status_code = 200
        response.request = requests.Request(method, url, data=kwargs.get("data")).prepare()
        response._content = json.dumps({"access_token": "google-access-token", "id_token": "google-id-token",
            "refresh_token": "google-refresh-token", "token_type": "Bearer", "expires_in": 3600,
            "scope": "openid https://www.googleapis.com/auth/userinfo.email"}).encode()
        return response
    monkeypatch.setattr(requests.Session, "request", request)
    assert "Signed in" in iap.login()
    for browser in browsers:
        browser.join(timeout=5)
        assert not browser.is_alive()
    assert auth[0]["code_challenge_method"] == ["S256"]
    assert auth[0]["access_type"] == ["offline"]
    assert exchange[0][0] == "https://oauth2.googleapis.com/token"
    assert exchange[0][1]["timeout"] == 30 and exchange[0][1]["allow_redirects"] is False
    assert "code_verifier" in dict(exchange[0][1]["data"])
    assert iap.path.exists()


@pytest.mark.parametrize("body", ["not-json", "[]", "{}", '{"web": {}}',
    '{"installed": {"client_id": "bad", "client_secret": "secret"}}'])
def test_malformed_client_configuration_is_safe(iap, body):
    Path(iap.client_file).write_text(body)
    with pytest.raises(AdminError, match="Desktop") as error:
        IAPAuth(GATEWAY, iap.client_file)
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("body", ["not-json", "[]", "{}", '{"client_id":"other"}'])
async def test_bad_saved_credentials_produce_login_guidance(iap, body):
    iap.save(credentials())
    iap.path.write_text(body)
    with pytest.raises(AdminError, match="iap-login"):
        await iap.authorize(httpx2.Request("GET", GATEWAY))


async def test_optional_dependency_failure_is_actionable(iap, monkeypatch):
    import builtins
    original = builtins.__import__
    def importing(name, *args, **kwargs):
        if name.startswith("google."):
            raise ImportError("not installed")
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", importing)
    with pytest.raises(AdminError, match=r"litellm-admin-mcp\[iap\]"):
        await iap.authorize(httpx2.Request("GET", GATEWAY))


async def test_redirect_does_not_send_iap_to_another_origin_even_if_client_follows(iap):
    iap.save(credentials())
    seen = []
    def handle(request):
        seen.append(request)
        return httpx2.Response(302, headers={"Location": "https://elsewhere.example.com"})
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle), follow_redirects=True) as client:
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client):
            with pytest.raises(AdminError, match="origin"):
                await client.get(GATEWAY)
    assert len(seen) == 1


async def test_litellm_browser_signin_refresh_and_logout_all_pass_through_iap(iap, tmp_path):
    from litellm_admin_mcp.signin import BrowserSignIn, CredentialStore
    iap.save(credentials())
    stub = SignInGateway()
    store = CredentialStore(tmp_path / "litellm")
    browser = Browser(stub)
    seen = []
    def handle(request):
        seen.append(request)
        assert request.headers["Proxy-Authorization"] == "Bearer google-id-token"
        return stub.handle(request)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle)) as client:
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client) as gateway:
            signin = BrowserSignIn(GATEWAY, client, store, open_browser=browser.open, timeout=5)
            async with connected(gateway, sign_in=signin) as session:
                data(await after_sign_in(session, "list_keys", {}))
            key = await signin.saved()
            assert await signin.renew(key)
            assert "Signed out" in await signin.sign_out()
    assert {"/.well-known/litellm-cli-auth", "/register", "/token", "/revoke", "/openapi.json", "/key/list"} <= {r.url.path for r in seen}


async def test_iap_denial_does_not_remove_litellm_signin(iap, tmp_path):
    from litellm_admin_mcp.signin import CredentialStore
    iap.save(credentials())
    stub, store = SignInGateway(), CredentialStore(tmp_path / "litellm")
    browser = Browser(stub)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(stub.handle)) as client:
        from litellm_admin_mcp.signin import BrowserSignIn
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client) as gateway:
            signin = BrowserSignIn(GATEWAY, client, store, open_browser=browser.open, timeout=5)
            async with connected(gateway, sign_in=signin) as session:
                data(await after_sign_in(session, "list_keys", {}))
            saved = store.load(GATEWAY)
    def denied(request):
        return httpx2.Response(401, headers={"x-goog-iap-generated-response": "true"})
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(denied)) as client:
        async with Gateway(Config(GATEWAY, iap_oauth_client_file=iap.client_file), client) as gateway:
            signin = BrowserSignIn(GATEWAY, client, store, open_browser=browser.open, timeout=5)
            async with connected(gateway, sign_in=signin) as session:
                result = await session.call_tool("list_keys", {})
                assert result.is_error and "IAP" in result.content[0].text
    assert store.load(GATEWAY) == saved
    assert not stub.revocations


def delayed_refresh(monkeypatch):
    started, finish = threading.Event(), threading.Event()
    calls = []
    def refresh(self, request):
        calls.append(True)
        started.set()
        assert finish.wait(5), "test did not release refresh"
        self.token = "fresh-access"
        self._id_token = "fresh-id"
        self.expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=1)
    monkeypatch.setattr(Credentials, "refresh", refresh)
    return started, finish, calls


async def test_logout_in_another_process_cannot_be_undone_by_inflight_refresh(iap, monkeypatch):
    iap.save(credentials(expired=True))
    started, finish, calls = delayed_refresh(monkeypatch)
    pending = asyncio.create_task(iap.authorize(httpx2.Request("GET", GATEWAY)))
    assert await asyncio.to_thread(started.wait, 3)
    code = "from litellm_admin_mcp.iap import IAPAuth; import sys; print('started', flush=True); print(IAPAuth(sys.argv[1], sys.argv[2]).logout())"
    process = subprocess.Popen([sys.executable, "-c", code, GATEWAY, iap.client_file], stdout=subprocess.PIPE, text=True)
    try:
        assert await asyncio.to_thread(process.stdout.readline) == "started\n"
        await asyncio.sleep(.1)
    finally:
        finish.set()
    await pending
    output, _ = await asyncio.to_thread(process.communicate, timeout=5)
    assert process.returncode == 0 and "Removed the local" in output
    assert not iap.path.exists()


async def test_refresh_cannot_overwrite_a_new_login(iap, monkeypatch):
    iap.save(credentials(expired=True))
    started, finish, calls = delayed_refresh(monkeypatch)
    pending = asyncio.create_task(iap.authorize(httpx2.Request("GET", GATEWAY)))
    assert await asyncio.to_thread(started.wait, 3)
    other = IAPAuth(GATEWAY, iap.client_file)
    login = asyncio.create_task(asyncio.to_thread(other.save, credentials(id_token="new-account-id")))
    try:
        await asyncio.sleep(.03)
    finally:
        finish.set()
    await asyncio.gather(pending, login)
    assert json.loads(iap.path.read_text())["id_token"] == "new-account-id"


async def test_cancelling_request_does_not_start_a_duplicate_refresh(iap, monkeypatch):
    iap.save(credentials(expired=True))
    started, finish, calls = delayed_refresh(monkeypatch)
    first = asyncio.create_task(iap.authorize(httpx2.Request("GET", GATEWAY)))
    assert await asyncio.to_thread(started.wait, 3)
    first.cancel()
    second = asyncio.create_task(iap.authorize(httpx2.Request("GET", GATEWAY)))
    try:
        await asyncio.sleep(.03)
    finally:
        finish.set()
    with pytest.raises(asyncio.CancelledError):
        await first
    await second
    assert len(calls) == 1


async def test_successful_write_then_iap_denial_warns_before_manual_retry(iap):
    iap.save(credentials())
    stub = StubGateway()
    def handle(request):
        if request.url.path == "/user/info" and stub.writes:
            return httpx2.Response(401, headers={"x-goog-iap-generated-response": "true"})
        return stub.handle(request)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handle)) as client:
        async with Gateway(Config(GATEWAY, api_key="alice-admin", iap_oauth_client_file=iap.client_file), client) as gateway:
            async with connected(gateway) as session:
                result = await session.call_tool("create_key", {"body": {"key_alias": "once"}})
    assert result.is_error
    assert "returned success" in result.content[0].text
    assert "Check gateway state before repeating" in result.content[0].text
    assert "sk-created" not in result.content[0].text
    assert len(stub.keys) == len(stub.writes) == 1


@pytest.mark.parametrize("token", [["a"], 10, True, {"x": "y"}])
async def test_saved_id_token_must_be_a_string(iap, token):
    iap.save(credentials())
    record = json.loads(iap.path.read_text())
    record["id_token"] = token
    iap.path.write_text(json.dumps(record))
    with pytest.raises(AdminError, match="iap-login"):
        await iap.authorize(httpx2.Request("GET", GATEWAY))
