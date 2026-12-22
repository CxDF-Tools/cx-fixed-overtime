"""
Shared Checkmarx One connection settings for the report scripts.

Each setting is looked up in this order; the first non-empty value wins:
  1. shell environment variables
  2. .env file: ./.env if present, or the file given with --env-file
  3. cx CLI config: ~/.checkmarx/checkmarxcli.yaml, or the macOS keychain (API key)

Variables:
  CX_APIKEY                        API key                       -- option 1
  CX_CLIENT_ID + CX_CLIENT_SECRET  OAuth client credentials      -- option 2
  CX_TENANT                        tenant name (IAM realm)
  CX_BASE_URI                      default https://ast.checkmarx.net
  CX_IAM_URI                       default: CX_BASE_URI with "ast." replaced by "iam."

If one source sets both kinds of credentials, the OAuth client is used.
"""
import os, re, subprocess, sys
from dataclasses import dataclass, field

DEFAULT_BASE_URI = "https://ast.checkmarx.net"
DEFAULT_ENV_FILE = ".env"


@dataclass
class Config:
    base: str
    iam: str
    tenant: str
    apikey: str | None = field(default=None, repr=False)
    client_id: str | None = None
    client_secret: str | None = field(default=None, repr=False)

    @property
    def token_url(self):
        return f"{self.iam}/auth/realms/{self.tenant}/protocol/openid-connect/token"

    @property
    def token_form(self):
        if self.client_id:
            return {"grant_type": "client_credentials", "client_id": self.client_id,
                    "client_secret": self.client_secret}
        return {"grant_type": "refresh_token", "client_id": "ast-app", "refresh_token": self.apikey}


def add_config_args(parser):
    parser.add_argument("--env-file", metavar="PATH",
                        help="file to read CX_* variables from (default: ./.env if present); "
                             "shell variables take precedence")


def parse_env_file(path):
    """Read KEY=VALUE lines. Supports comments, `export KEY=...` and quoted values."""
    values = {}
    with open(path, encoding="utf-8-sig") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$", line)
            if not m:
                sys.exit(f"{path}:{n}: expected KEY=VALUE")
            key, value = m.groups()
            quoted = re.match(r"""(["'])(.*?)\1\s*(?:#.*)?$""", value)
            values[key] = quoted.group(2) if quoted else re.sub(r"(^|\s+)#.*$", "", value).strip()
    return values


def load_env_file(path=None):
    if path is None:
        if not os.path.isfile(DEFAULT_ENV_FILE):
            return {}
        path = DEFAULT_ENV_FILE
    try:
        return parse_env_file(path)
    except (OSError, UnicodeDecodeError) as e:
        sys.exit(f"Cannot read env file {path}: {e}")


def load_cli_config():
    cfg = {}
    path = os.path.expanduser("~/.checkmarx/checkmarxcli.yaml")
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                m = re.match(r"^(cx_apikey|cx_base_uri|cx_tenant):\s*\"?([^\"\n]*)\"?\s*$", line)
                if m:
                    cfg[m.group(1).upper()] = m.group(2).strip()
    return cfg


def keychain_apikey():
    """macOS: newer `cx configure` stores the API key in the login keychain
    (service 'checkmarx-ast-cli', account '<hash>:cx_apikey'), not in the yaml."""
    if sys.platform != "darwin":
        return None
    try:
        dump = subprocess.run(["security", "dump-keychain"], capture_output=True, text=True, timeout=30).stdout
        acct = None
        for block in dump.split("keychain:")[1:]:
            if '"svce"<blob>="checkmarx-ast-cli"' in block:
                m = re.search(r'"acct"<blob>="([^"]*:cx_apikey)"', block)
                if m:
                    acct = m.group(1)
                    break
        if not acct:
            return None
        r = subprocess.run(["security", "find-generic-password", "-s", "checkmarx-ast-cli", "-a", acct, "-w"],
                           capture_output=True, text=True, timeout=30)
        return r.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def load_config(env_file=None):
    sources = [os.environ, load_env_file(env_file), load_cli_config()]

    def first(name):
        return next((s[name] for s in sources if s.get(name)), None)

    # Take credentials from a single source, so a key in the shell beats a client in .env.
    creds = {}
    for s in sources:
        if s.get("CX_CLIENT_ID") and s.get("CX_CLIENT_SECRET"):
            creds = {"client_id": s["CX_CLIENT_ID"], "client_secret": s["CX_CLIENT_SECRET"]}
        elif s.get("CX_APIKEY"):
            creds = {"apikey": s["CX_APIKEY"]}
        if creds:
            break
    # A client ID and secret may also be split, e.g. ID in .env and secret in the shell.
    if not creds and first("CX_CLIENT_ID") and first("CX_CLIENT_SECRET"):
        creds = {"client_id": first("CX_CLIENT_ID"), "client_secret": first("CX_CLIENT_SECRET")}
    if not creds:
        key = keychain_apikey()
        creds = {"apikey": key} if key else {}

    tenant = first("CX_TENANT")
    missing = []
    if not tenant:
        missing.append("CX_TENANT")
    if not creds:
        missing.append("CX_APIKEY (or CX_CLIENT_ID and CX_CLIENT_SECRET)")
    if missing:
        sys.exit(f"Missing {' and '.join(missing)}: set in the shell or a .env file, or run `cx configure`.")

    base = (first("CX_BASE_URI") or DEFAULT_BASE_URI).rstrip("/")
    # ast.checkmarx.net -> iam.checkmarx.net ; eu.ast.checkmarx.net -> eu.iam.checkmarx.net
    iam = (first("CX_IAM_URI") or re.sub(r"(^|[/.])ast\.", r"\1iam.", base, count=1)).rstrip("/")
    return Config(base=base, iam=iam, tenant=tenant, **creds)
