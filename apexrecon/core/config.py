"""Configuration management for apexrecon."""

from dataclasses import dataclass, field
import configparser
import os
from pathlib import Path
from typing import Dict, Optional

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

PACKAGE_DIR = Path(__file__).resolve().parent.parent
WORDLISTS_DIR = PACKAGE_DIR / "wordlists"


def get_config_dir() -> Path:
    """Return the user-level configuration directory (~/.apexrecon)."""
    override = os.environ.get("APEXRECON_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".apexrecon"


def get_config_path() -> Path:
    """Return the path to the API key configuration file."""
    return get_config_dir() / "config.ini"


def ensure_config_file(config_path: Optional[Path] = None) -> Optional[Path]:
    """Create the default config.ini template if it does not yet exist."""
    path = config_path or get_config_path()
    if not path.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            template = (
                "[API]\n"
                "# Optional API keys for passive reconnaissance sources.\n"
                "# Environment variables APEXRECON_VT_API_KEY, APEXRECON_ST_API_KEY,\n"
                "# and APEXRECON_URLSCAN_API_KEY override values in this file.\n"
                "virustotal =\n"
                "securitytrails =\n"
                "urlscan =\n"
            )
            path.write_text(template, encoding="utf-8")
        except OSError:
            return None
    return path


def load_config_file(config_path: Optional[Path] = None) -> configparser.ConfigParser:
    """Load config.ini if present, creating the template if writable."""
    parser = configparser.ConfigParser()
    path = ensure_config_file(config_path)
    if path and path.exists():
        parser.read(path, encoding="utf-8")
    return parser


def get_api_keys(config_path: Optional[Path] = None) -> Dict[str, str]:
    """Read API keys from environment variables with fallback to config.ini."""
    parser = load_config_file(config_path)
    section = parser["API"] if parser.has_section("API") else {}

    def _get(env_name: str, ini_key: str) -> str:
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return env_val
        return str(section.get(ini_key, "")).strip()

    return {
        "virustotal": _get("APEXRECON_VT_API_KEY", "virustotal"),
        "securitytrails": _get("APEXRECON_ST_API_KEY", "securitytrails"),
        "urlscan": _get("APEXRECON_URLSCAN_API_KEY", "urlscan"),
    }


@dataclass
class ScanConfig:
    """Runtime configuration shared across recon modules."""

    threads: int = 30
    timeout: float = 5.0
    proxy: Optional[str] = None
    user_agent: str = DEFAULT_USER_AGENT
    rate_limit: float = 0.0
    verify_ssl: bool = True
    no_color: bool = False
    quiet: bool = False
    wordlist: Optional[str] = None
    port_spec: str = "top100"
    api_keys: Dict[str, str] = field(default_factory=dict)

    @property
    def proxies(self) -> Optional[Dict[str, str]]:
        """Return a requests-compatible proxy mapping if a proxy is configured."""
        if not self.proxy:
            return None
        return {"http": self.proxy, "https": self.proxy}

    @property
    def default_dir_wordlist(self) -> Path:
        """Return custom wordlist if provided, else the built-in dirlist.txt."""
        return Path(self.wordlist) if self.wordlist else WORDLISTS_DIR / "dirlist.txt"

    @property
    def default_admin_wordlist(self) -> Path:
        """Return custom wordlist if provided, else the built-in paths.txt."""
        return Path(self.wordlist) if self.wordlist else WORDLISTS_DIR / "paths.txt"

    @property
    def default_subdomain_wordlist(self) -> Path:
        """Return the built-in subdomain wordlist path."""
        return WORDLISTS_DIR / "wordlist2.txt"
