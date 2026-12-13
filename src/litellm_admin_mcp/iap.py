"""Optional Google IAP credentials for a local connector's outgoing HTTP calls.

Google authentication and LiteLLM authentication are separate. Never replace the
caller's Authorization header or retry a gateway operation after a rejection.
"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets

import httpx2

from .config import gateway_origin
from .gateway import AdminError, valid_credential


AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URI = "https://oauth2.googleapis.com/token"
SCOPES = ["openid", "https://www.googleapis.com/auth/userinfo.email"]
LOGIN_HELP = "Run litellm-admin-mcp iap-login with the same gateway and OAuth client settings."


class IAPError(AdminError):
    def __init__(self, message):
        # A Google failure must not be mistaken for an expired LiteLLM credential.
        super().__init__(message, 503)


def google_credentials():
    try:
        from google.oauth2.credentials import Credentials
        from google.auth.transport.requests import Request
    except ImportError:
        raise IAPError("Google IAP support requires the optional dependency: install litellm-admin-mcp[iap].") from None
    return Credentials, Request


class IAPAuth:
    def __init__(self, gateway: str, client_file: str):
        self.gateway = gateway_origin(gateway)
        if not self.gateway.startswith("https://"):
            raise IAPError("Google IAP requires an HTTPS gateway.")
        self.client_file = client_file
        try:
            installed = json.loads(Path(client_file).expanduser().read_text())["installed"]
            self.client_id, self.client_secret = installed["client_id"], installed["client_secret"]
            if (not isinstance(self.client_id, str) or not self.client_id.endswith(".apps.googleusercontent.com")
                    or not isinstance(self.client_secret, str) or not self.client_secret):
                raise ValueError()
        except (OSError, ValueError, KeyError, TypeError):
            raise IAPError("LITELLM_IAP_OAUTH_CLIENT_FILE must name a Google Desktop app OAuth client JSON file.") from None
        directory = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config") / "litellm-admin-mcp" / "iap"
        key = hashlib.sha256((self.gateway + "\n" + self.client_id).encode()).hexdigest()
        self.path = directory / f"{key}.json"
        try:
            from filelock import FileLock
        except ImportError:
            raise IAPError("Google IAP support requires the optional dependency: install litellm-admin-mcp[iap].") from None
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        # OS-backed locking also covers other connector/login/logout processes.
        # The worker holds this even when its awaiting tool call is cancelled.
        self._store_lock = FileLock(str(self.path) + ".lock", timeout=30, mode=0o600)
        self._lock = asyncio.Lock()

    def save(self, credentials):
        with self._store_lock:
            self._save(credentials)

    def _save(self, credentials):
        if (credentials.client_id != self.client_id or not credentials.refresh_token
                or not isinstance(credentials.id_token, str) or not credentials.id_token or credentials.expiry is None):
            raise IAPError("Google did not return renewable IAP credentials. " + LOGIN_HELP)
        try:
            valid_credential(credentials.id_token)
        except AdminError:
            raise IAPError("Google returned an invalid IAP credential. " + LOGIN_HELP) from None
        record = json.loads(credentials.to_json())
        # google-auth's authorized-user JSON omits the ID token. Store it too;
        # an access token alone is not the credential used by this IAP provider.
        record["id_token"] = credentials.id_token
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.parent.chmod(0o700)
        staged = self.path.with_name(f".{self.path.name}.{secrets.token_hex(8)}")
        try:
            with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump(record, file)
            os.replace(staged, self.path)
        finally:
            staged.unlink(missing_ok=True)

    def _token(self):
        try:
            with self._store_lock:
                return self._locked_token()
        except IAPError:
            raise
        except Exception:
            raise IAPError("Google IAP credentials are unavailable or busy; try again after the other login operation finishes.") from None

    def _locked_token(self):
        Credentials, Request = google_credentials()
        try:
            record = json.loads(self.path.read_text())
            if record["client_id"] != self.client_id:
                raise ValueError()
            credentials = Credentials.from_authorized_user_info(record, scopes=SCOPES)
            token = record.get("id_token")
            if not credentials.valid or not token:
                transport = Request()
                def request(*args, **kwargs):
                    kwargs.update(timeout=30, allow_redirects=False)
                    return transport(*args, **kwargs)
                try:
                    credentials.refresh(request)
                finally:
                    transport.session.close()
                self.save(credentials)
                token = credentials.id_token
            if not isinstance(token, str):
                raise ValueError()
            return valid_credential(token)
        except Exception:
            # SDK errors may contain token endpoint bodies, credentials or URLs.
            # Leave the saved sign-in intact on transient failures.
            raise IAPError("Google IAP sign-in is missing, expired, or could not be refreshed. " + LOGIN_HELP) from None

    async def authorize(self, request: httpx2.Request):
        target = httpx2.URL(self.gateway)
        if (request.url.scheme, request.url.host, request.url.port) != (target.scheme, target.host, target.port):
            raise IAPError("Refusing to send Google IAP credentials outside the configured gateway origin.")
        async with self._lock:
            # Reload inside the lock: subsequent calls reuse the refreshed file,
            # and a running connector observes logout by another local process.
            token = await asyncio.to_thread(self._token)
        request.headers["Proxy-Authorization"] = "Bearer " + token

    async def check_response(self, response: httpx2.Response):
        if response.status_code >= 300 and "x-goog-iap-generated-response" in response.headers:
            await response.aclose()
            raise IAPError("Google IAP rejected the request. Check IAP access and the programmatic OAuth client allowlist. "
                           + LOGIN_HELP + " Gateway operations are not retried.")

    def login(self):
        try:
            from google_auth_oauthlib.flow import InstalledAppFlow
        except ImportError:
            raise IAPError("Google IAP login requires the optional dependency: install litellm-admin-mcp[iap].") from None
        try:
            # Use fixed Google endpoints rather than URLs in a downloaded file.
            flow = InstalledAppFlow.from_client_config({"installed": {
                "client_id": self.client_id, "client_secret": self.client_secret,
                "auth_uri": AUTH_URI, "token_uri": TOKEN_URI,
            }}, SCOPES, autogenerate_code_verifier=True)
            original = flow.oauth2session.request
            def request(*args, **kwargs):
                kwargs.update(timeout=30, allow_redirects=False)
                return original(*args, **kwargs)
            flow.oauth2session.request = request
            credentials = flow.run_local_server(host="127.0.0.1", port=0, timeout_seconds=300,
                access_type="offline", prompt="consent", success_message="Signed in to Google for IAP. You can close this window.")
            self.save(credentials)
        except Exception:
            raise IAPError("Google IAP browser sign-in did not complete. Check the Desktop OAuth client and try iap-login again.") from None
        return "Signed in to Google for IAP. The connector will refresh this local sign-in when needed. LiteLLM authentication is separate."

    def logout(self):
        with self._store_lock:
            self.path.unlink(missing_ok=True)
        return ("Removed the local Google IAP sign-in for this gateway and OAuth client. "
                "Already issued tokens may remain valid until expiry. To revoke the Google grant, remove this app's "
                "access in your Google Account; that may also affect other uses of the same OAuth application. "
                "Your LiteLLM sign-in was not changed.")
