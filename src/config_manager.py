"""
Encrypted Configuration Manager
Handles secure storage of MCP and LLM credentials using Fernet encryption
"""

import base64
import copy
import json
import os
import tempfile
from pathlib import Path
from typing import Callable, Dict, Any, Optional, Tuple
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dataclasses import dataclass, asdict, field

from app_version import APP_VERSION
from capabilities.models import CapabilityConfig


MASKED_SECRET = "***"


class ConfigRecoveryError(RuntimeError):
    """Safe to show at startup, even when the underlying failure contains private data."""

    def __init__(self, reason: str):
        super().__init__(
            f"Discovery configuration recovery required. {reason} "
            "Stop Discovery and check the runtime folder and file permissions. "
            "Preserve the entire folder. If recovery is needed, restore the matching "
            "config.encrypted, .config.key, security.db, .discovery-plugins/ and output/ from one stopped "
            "backup into a separate folder. Do not regenerate the key."
        )


def _present(path: Path) -> bool:
    """A dangling link is still an entry. Only absence is safe for first use."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _has_runtime_data(config_path: Path) -> bool:
    """Look for an incomplete installation without opening its private stores."""
    root = config_path.parent
    markers = {
        "security.db", "security.db-wal", "security.db-shm", "security.db-journal",
        ".discovery-4-live", ".discovery-plugins",
    }
    if any(entry.name in markers or entry.name.startswith(config_path.name + ".corrupted-")
           for entry in root.iterdir()):
        return True
    output = root / "output"
    if not _present(output):
        return False
    stores = {
        ".decisions", ".plugin-cases", "workbench", "index_freshness", "incognito",
        "chat_data", "chat_memory", "knowledge_library", "rag", "environment_memory",
        "scopes", "discovery_sessions.json", "runtime_jobs", "runtime_state.json",
    }
    reports = (
        "v2_intelligence_blueprint_", "v2_insights_brief_", "v2_ai_summary_",
        "v2_operator_runbook_", "v2_developer_handoff_", "discovery_export_", "discovery_report_",
    )
    return any(entry.name in stores or entry.name.startswith(reports) for entry in output.iterdir())


def is_unset_secret(value: Any) -> bool:
    """Blank values and the mask the API hands to the browser both mean "keep the stored secret"."""
    return str(value or "").strip() in {"", MASKED_SECRET}


def clean_secret(value: Any) -> str:
    """Drop whitespace and a pasted "Bearer " prefix; HTTP clients reject header values with stray whitespace."""
    cleaned = str(value or "").strip()
    if cleaned[:7].lower() == "bearer ":
        cleaned = cleaned[7:].strip()
    return cleaned


def _same_endpoint(left: Any, right: Any) -> bool:
    return str(left or "").strip().rstrip("/").lower() == str(right or "").strip().rstrip("/").lower()


def _known_fields(dataclass_type, values: Any) -> Dict[str, Any]:
    """Keep only keys the dataclass defines, so configs written by other versions still load."""
    if not isinstance(values, dict):
        return {}
    allowed = set(getattr(dataclass_type, '__dataclass_fields__', {}).keys())
    return {key: value for key, value in values.items() if key in allowed}

@dataclass
class MCPConfig:
    """MCP Server configuration"""
    url: str = "https://splunk:8089/services/mcp"
    token: str = ""
    verify_ssl: bool = True
    ca_bundle_path: Optional[str] = None

@dataclass
class LLMCredential:
    """Saved LLM credential configuration"""
    name: str
    provider: str
    api_key: str
    model: str
    endpoint_url: Optional[str] = None
    max_tokens: int = 16000
    temperature: float = 0.7
    auto_tune: bool = True
    context_window: int = 0  # 0 = derive from the model profile
    request_timeout: int = 0  # seconds; 0 = derive from the model profile
    reasoning_effort: str = ""  # "", "low", "medium", or "high"

@dataclass
class MCPCredential:
    """Saved MCP server configuration"""
    name: str
    url: str
    token: str
    verify_ssl: bool = True
    ca_bundle_path: Optional[str] = None
    description: Optional[str] = None  # User-friendly description

@dataclass
class LLMConfig:
    """LLM configuration (active settings)"""
    provider: str = "openai"  # openai, azure, anthropic, gemini, ollama, custom
    api_key: str = ""
    model: str = "gpt-4o-mini"
    endpoint_url: Optional[str] = None
    max_tokens: int = 16000
    temperature: float = 0.7
    # When auto_tune is on, the app picks output budget, temperature, context, and
    # timeouts from the model profile; max_tokens and temperature apply only when off.
    auto_tune: bool = True
    context_window: int = 0  # 0 = derive from the model profile
    request_timeout: int = 0  # seconds; 0 = derive from the model profile
    reasoning_effort: str = ""  # "", "low", "medium", or "high"

@dataclass
class ServerConfig:
    """Web server configuration"""
    port: int = 8003
    host: str = "127.0.0.1"
    cors_origins: list = None
    trusted_hosts: list = None
    debug_mode: bool = False  # Enable debug logging to popup window
    
    def __post_init__(self):
        if self.cors_origins is None:
            self.cors_origins = ["*"]
        if self.trusted_hosts is None:
            self.trusted_hosts = ["*"]

@dataclass
class OIDCConfig:
    """OIDC provider settings for Splunk Discovery Tool external authentication."""
    issuer_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    audience: Optional[str] = None
    scopes: list = field(default_factory=lambda: ["openid", "profile", "email"])
    username_claim: str = "preferred_username"
    email_claim: str = "email"
    role_claim: str = "roles"
    default_role: str = "viewer"
    mcp_assignment_claim: Optional[str] = None

    def __post_init__(self):
        if self.scopes is None:
            self.scopes = ["openid", "profile", "email"]

@dataclass
class SecurityConfig:
    """Install-wide security feature toggles and defaults."""
    auth_enabled: bool = False
    auth_provider: str = "local_password"
    external_api_enabled: bool = False
    external_mcp_enabled: bool = False
    external_api_rate_limit_requests: int = 30
    external_api_rate_limit_window_seconds: int = 60
    external_mcp_rate_limit_requests: int = 30
    external_mcp_rate_limit_window_seconds: int = 60
    session_timeout_minutes: int = 480
    password_min_length: int = 12
    require_password_reset_on_first_login: bool = True
    oidc: OIDCConfig = field(default_factory=OIDCConfig)

    def __post_init__(self):
        if isinstance(self.oidc, dict):
            self.oidc = OIDCConfig(**self.oidc)
        elif self.oidc is None:
            self.oidc = OIDCConfig()

@dataclass
class LibraryConfig:
    """Knowledge library settings. Online sources stay off until an admin turns them on."""
    allow_online_sources: bool = False

@dataclass
class AppConfig:
    """Complete application configuration"""
    mcp: MCPConfig
    llm: LLMConfig
    server: ServerConfig
    security: SecurityConfig = field(default_factory=SecurityConfig)
    library: LibraryConfig = field(default_factory=LibraryConfig)
    saved_credentials: Dict[str, LLMCredential] = None  # name -> credential mapping
    saved_mcp_configs: Dict[str, MCPCredential] = None  # name -> MCP config mapping
    capabilities: Dict[str, CapabilityConfig] = field(default_factory=dict)
    active_credential_name: Optional[str] = None  # Currently active credential
    active_mcp_config_name: Optional[str] = None  # Currently active MCP config
    version: str = APP_VERSION
    
    def __post_init__(self):
        if self.security is None:
            self.security = SecurityConfig()
        if self.library is None:
            self.library = LibraryConfig()
        if self.saved_credentials is None:
            self.saved_credentials = {}
        if self.saved_mcp_configs is None:
            self.saved_mcp_configs = {}
        if self.capabilities is None:
            self.capabilities = {}

class ConfigManager:
    """Manages encrypted configuration storage"""
    
    def __init__(self, config_path: str = "config.encrypted"):
        self.config_path = Path(config_path).absolute()
        self.key_path = self.config_path.with_name(".config.key")
        self._key = None
        self._config = None
        self.last_save_error: Optional[str] = None

        try:
            has_config, has_key = _present(self.config_path), _present(self.key_path)
            if has_config != has_key:
                missing = ".config.key" if has_config else "config.encrypted"
                raise ConfigRecoveryError(f"{missing} is missing.")
            if not has_config:
                if _has_runtime_data(self.config_path):
                    raise ConfigRecoveryError("Existing Discovery data has no configuration or key.")
                self._create_pair()
            self._config = self.load()
        except OSError:
            raise ConfigRecoveryError("Could not inspect or initialize the runtime folder.") from None

    def _create_pair(self) -> None:
        """Create both private files exclusively. An interrupted first run cannot reset a key."""
        self._key = Fernet.generate_key()
        encrypted = self._encrypt(self._config_to_dict(self._create_default_config()))
        for path, data in ((self.key_path, self._key), (self.config_path, encrypted)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())

    def _read_config_bytes(self) -> bytes:
        try:
            if not self.key_path.is_file() or not self.config_path.is_file():
                raise ConfigRecoveryError("The configuration or its key is missing or invalid.")
            key = self.key_path.read_bytes()
            if self._key is not None and self._key != key:
                raise ConfigRecoveryError("The installation key changed while Discovery was running.")
            self._key = key
            return self.config_path.read_bytes()
        except OSError:
            raise ConfigRecoveryError("Could not read the configuration or its key.") from None
    
    def derived_fernet(self, purpose: str) -> Fernet:
        """A separate key for one feature's encrypted files, derived from the configuration key."""
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=f"dt4sms:{purpose}".encode("utf-8"))
        return Fernet(base64.urlsafe_b64encode(hkdf.derive(base64.urlsafe_b64decode(self._key))))

    def _create_default_config(self) -> AppConfig:
        """Create default configuration"""
        return AppConfig(
            mcp=MCPConfig(),
            llm=LLMConfig(),
            server=ServerConfig(),
            security=SecurityConfig(),
        )
    
    def _encrypt(self, data: Dict[str, Any]) -> bytes:
        """Encrypt configuration data"""
        fernet = Fernet(self._key)
        json_data = json.dumps(data).encode()
        return fernet.encrypt(json_data)
    
    def _decrypt(self, encrypted_data: bytes) -> Dict[str, Any]:
        """Decrypt configuration data"""
        fernet = Fernet(self._key)
        decrypted_data = fernet.decrypt(encrypted_data)
        return json.loads(decrypted_data.decode())
    
    def load(self) -> AppConfig:
        """Load and decrypt configuration"""
        encrypted_data = self._read_config_bytes()
        try:
            config_dict = self._decrypt(encrypted_data)
            # Legacy settings may omit security and other later sections. Never
            # turn a malformed section into defaults or a string into an auth flag.
            if not isinstance(config_dict, dict) or not isinstance(config_dict.get("server"), dict):
                raise ValueError
            for section in ("mcp", "llm", "security"):
                if section in config_dict and not isinstance(config_dict[section], dict):
                    raise ValueError
            security_data = config_dict.get("security", {})
            modern = str(config_dict.get("version", "")).startswith(("3.", "4."))
            if (modern or "security" in config_dict) and "auth_enabled" not in security_data:
                raise ValueError
            for flag in ("auth_enabled", "external_api_enabled", "external_mcp_enabled",
                         "require_password_reset_on_first_login"):
                if flag in security_data and not isinstance(security_data[flag], bool):
                    raise ValueError
            if security_data.get("auth_provider", "local_password") not in ("local_password", "oidc"):
                raise ValueError
            if not isinstance(security_data.get("oidc", {}), dict):
                raise ValueError

            # Reconstruct AppConfig from dict
            mcp = MCPConfig(**_known_fields(MCPConfig, config_dict.get('mcp', {})))
            llm = LLMConfig(**_known_fields(LLMConfig, config_dict.get('llm', {})))
            server = ServerConfig(**_known_fields(ServerConfig, config_dict.get('server', {})))
            security = SecurityConfig(**_known_fields(SecurityConfig, config_dict.get('security', {})))
            library = LibraryConfig(**_known_fields(LibraryConfig, config_dict.get('library', {})))
            
            # Reconstruct saved credentials
            saved_creds_dict = config_dict.get('saved_credentials', {})
            saved_credentials = {
                name: LLMCredential(**_known_fields(LLMCredential, cred_data))
                for name, cred_data in saved_creds_dict.items()
            }
            
            # Reconstruct saved MCP configs
            saved_mcp_dict = config_dict.get('saved_mcp_configs', {})
            saved_mcp_configs = {
                name: MCPCredential(**_known_fields(MCPCredential, mcp_data))
                for name, mcp_data in saved_mcp_dict.items()
            }

            saved_capabilities_dict = config_dict.get('capabilities', {})
            capabilities = {
                name: CapabilityConfig(**capability_data)
                for name, capability_data in saved_capabilities_dict.items()
            }
            
            config = AppConfig(
                mcp=mcp,
                llm=llm,
                server=server,
                security=security,
                library=library,
                saved_credentials=saved_credentials,
                saved_mcp_configs=saved_mcp_configs,
                capabilities=capabilities,
                active_credential_name=config_dict.get('active_credential_name'),
                active_mcp_config_name=config_dict.get('active_mcp_config_name'),
                version=config_dict.get('version', '1.0.0')
            )
        except Exception:
            raise ConfigRecoveryError("The configuration is invalid or does not match its key.") from None
        self._loaded_bytes = encrypted_data
        self._config = config
        return config

    def _write_config_bytes(self, data: bytes) -> None:
        target = self.config_path
        directory = target.parent if str(target.parent) else Path(".")
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(directory))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            # Refuse a stale save after a failed reload or an external change.
            # A failed atomic rename must never fall back to truncating the original.
            if self._read_config_bytes() != self._loaded_bytes:
                raise ConfigRecoveryError("The configuration changed while Discovery was running.")
            os.replace(temp_name, target)
            self._loaded_bytes = data
        finally:
            if os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
    
    @staticmethod
    def _config_to_dict(config: AppConfig) -> Dict[str, Any]:
        return {
            'mcp': asdict(config.mcp),
            'llm': asdict(config.llm),
            'server': asdict(config.server),
            'security': asdict(config.security),
            'library': asdict(config.library),
            'saved_credentials': {name: asdict(cred) for name, cred in config.saved_credentials.items()},
            'saved_mcp_configs': {name: asdict(mcp_config) for name, mcp_config in config.saved_mcp_configs.items()},
            'capabilities': {name: asdict(capability) for name, capability in config.capabilities.items()},
            'active_credential_name': config.active_credential_name,
            'active_mcp_config_name': config.active_mcp_config_name,
            'version': config.version
        }

    def probe_save(self, apply: Optional[Callable[[AppConfig], None]] = None) -> Dict[str, Any]:
        """Run the save pipeline on a copy of the config without replacing the config file.

        The encrypted result goes to a temporary file next to the config file, is read back
        and decrypted, then removed. Raises whatever a real save would raise.
        """
        if self._read_config_bytes() != self._loaded_bytes:
            raise ConfigRecoveryError("The configuration changed while Discovery was running.")
        candidate = copy.deepcopy(self._config)
        if apply is not None:
            apply(candidate)
        config_dict = self._config_to_dict(candidate)
        encrypted_data = self._encrypt(config_dict)
        directory = self.config_path.parent if str(self.config_path.parent) else Path(".")
        fd, temp_name = tempfile.mkstemp(prefix=f".{self.config_path.name}.probe.", suffix=".tmp", dir=str(directory))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encrypted_data)
                handle.flush()
                os.fsync(handle.fileno())
            with open(temp_name, "rb") as handle:
                round_trip = self._decrypt(handle.read())
            if round_trip != json.loads(json.dumps(config_dict)):
                raise ValueError("The settings read back from the test file did not match what was written")
        finally:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        return {"bytes": len(encrypted_data), "directory": str(directory.resolve())}

    def save(self, config: AppConfig):
        """Encrypt and save configuration"""
        try:
            encrypted_data = self._encrypt(self._config_to_dict(config))
            self._write_config_bytes(encrypted_data)
            
            # Secure the config file (Unix only)
            try:
                if os.name != 'nt':  # Not Windows
                    os.chmod(self.config_path, 0o600)
            except Exception as chmod_error:
                print(f"Warning: Could not set file permissions: {chmod_error}")
            
            self._config = config
            self.last_save_error = None
            return True
        except ConfigRecoveryError as exc:
            self.last_save_error = str(exc)
            return False
        except Exception as e:
            self.last_save_error = f"{type(e).__name__}: {e} (config file: {self.config_path.resolve()})"
            print(f"Error saving config: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def get(self) -> AppConfig:
        """Get current configuration"""
        return self._config
    
    def update_mcp(self, **kwargs) -> bool:
        """Update MCP configuration"""
        candidate = copy.deepcopy(self._config)
        for key, value in kwargs.items():
            if key == 'token':
                if str(value or '').strip() == MASKED_SECRET:
                    continue
                value = clean_secret(value)
            if hasattr(candidate.mcp, key):
                setattr(candidate.mcp, key, value)
        return self.save(candidate)
    
    def update_llm(self, **kwargs) -> bool:
        """Update LLM configuration"""
        candidate = copy.deepcopy(self._config)
        for key, value in kwargs.items():
            if key == 'api_key':
                if str(value or '').strip() == MASKED_SECRET:
                    continue
                value = clean_secret(value)
            if hasattr(candidate.llm, key):
                setattr(candidate.llm, key, value)
        return self.save(candidate)
    
    def update_server(self, **kwargs) -> bool:
        """Update server configuration"""
        candidate = copy.deepcopy(self._config)
        for key, value in kwargs.items():
            if hasattr(candidate.server, key):
                setattr(candidate.server, key, value)
        return self.save(candidate)

    def update_security(self, **kwargs) -> bool:
        """Update install-wide security configuration."""
        candidate = copy.deepcopy(self._config)
        for key, value in kwargs.items():
            if key == 'oidc':
                current_oidc = candidate.security.oidc if isinstance(candidate.security.oidc, OIDCConfig) else OIDCConfig()
                merged_oidc = asdict(current_oidc)
                incoming_oidc = asdict(value) if isinstance(value, OIDCConfig) else dict(value or {}) if isinstance(value, dict) else {}
                allowed_fields = set(OIDCConfig.__dataclass_fields__.keys())
                for oidc_key, oidc_value in incoming_oidc.items():
                    if oidc_key not in allowed_fields:
                        continue
                    if oidc_key == 'client_secret' and str(oidc_value or '').strip() in {'', '***'}:
                        continue
                    merged_oidc[oidc_key] = oidc_value
                candidate.security.oidc = OIDCConfig(**merged_oidc)
                continue
            if hasattr(candidate.security, key):
                setattr(candidate.security, key, value)
        return self.save(candidate)

    def update_library(self, **kwargs) -> bool:
        """Update knowledge library settings."""
        candidate = copy.deepcopy(self._config)
        for key, value in kwargs.items():
            if hasattr(candidate.library, key):
                setattr(candidate.library, key, value)
        return self.save(candidate)

    def get_capability(self, name: str) -> Optional[CapabilityConfig]:
        """Get a saved capability state by name."""
        return self._config.capabilities.get(name)

    def list_capabilities(self) -> Dict[str, CapabilityConfig]:
        """List saved capability state."""
        return self._config.capabilities.copy()

    def save_capability(self, capability: CapabilityConfig) -> bool:
        """Save one capability state entry."""
        self._config.capabilities[capability.name] = capability
        return self.save(self._config)

    def update_capability(self, name: str, **kwargs) -> bool:
        """Update a capability state record."""
        capability = self.get_capability(name)
        if capability is None:
            return False

        for key, value in kwargs.items():
            if key == 'config' and isinstance(value, dict):
                merged = dict(capability.config)
                merged.update(value)
                capability.config = merged
                continue
            if hasattr(capability, key):
                setattr(capability, key, value)
        return self.save(self._config)
    
    # Credential Vault Management
    def save_credential(self, name: str, provider: str, api_key: str, model: str, 
                       endpoint_url: Optional[str] = None, max_tokens: int = 16000, 
                       temperature: float = 0.7, auto_tune: bool = True,
                       context_window: int = 0, request_timeout: int = 0,
                       reasoning_effort: str = "", activate: bool = False) -> bool:
        """Save a named LLM credential.

        A blank or masked api_key keeps the key already stored under this name, or the
        active key when the credential points at the same provider and endpoint.
        """
        name = str(name or "").strip()
        if not name:
            self.last_save_error = "Credential name is required"
            return False
        if is_unset_secret(api_key):
            api_key = self.resolve_llm_api_key(name, provider, endpoint_url)
        api_key = clean_secret(api_key)
        credential = LLMCredential(
            name=name,
            provider=provider,
            api_key=api_key,
            model=model,
            endpoint_url=endpoint_url,
            max_tokens=max_tokens,
            temperature=temperature,
            auto_tune=bool(auto_tune),
            context_window=int(context_window or 0),
            request_timeout=int(request_timeout or 0),
            reasoning_effort=str(reasoning_effort or ""),
        )
        candidate = copy.deepcopy(self._config)
        candidate.saved_credentials[name] = credential
        if activate:
            self._apply_llm_credential(candidate, name, credential)
        return self.save(candidate)

    def resolve_llm_api_key(self, name: Optional[str], provider: Any, endpoint_url: Any) -> str:
        return self.resolve_llm_api_key_with_source(name, provider, endpoint_url)[0]

    def resolve_llm_api_key_with_source(self, name: Optional[str], provider: Any, endpoint_url: Any) -> Tuple[str, str]:
        """Return the key to use for a blank/masked entry and where it came from ("saved", "active", or "")."""
        existing = self._config.saved_credentials.get(str(name or "").strip())
        if existing is not None and not is_unset_secret(existing.api_key):
            return existing.api_key, "saved"
        active = self._config.llm
        if (
            str(provider or "").strip().lower() == str(active.provider or "").strip().lower()
            and _same_endpoint(endpoint_url, active.endpoint_url)
            and not is_unset_secret(active.api_key)
        ):
            return active.api_key, "active"
        return "", ""

    @staticmethod
    def _apply_llm_credential(config: AppConfig, name: str, credential: LLMCredential) -> None:
        config.llm.provider = credential.provider
        config.llm.api_key = "" if is_unset_secret(credential.api_key) else credential.api_key
        config.llm.model = credential.model
        config.llm.endpoint_url = credential.endpoint_url
        config.llm.max_tokens = credential.max_tokens
        config.llm.temperature = credential.temperature
        config.llm.auto_tune = credential.auto_tune
        config.llm.context_window = credential.context_window
        config.llm.request_timeout = credential.request_timeout
        config.llm.reasoning_effort = credential.reasoning_effort
        config.active_credential_name = name
    
    def get_credential(self, name: str) -> Optional[LLMCredential]:
        """Get a saved credential by name"""
        return self._config.saved_credentials.get(name)
    
    def list_credentials(self) -> Dict[str, LLMCredential]:
        """List all saved credentials"""
        return self._config.saved_credentials.copy()
    
    def delete_credential(self, name: str) -> bool:
        """Delete a saved credential"""
        if name in self._config.saved_credentials:
            candidate = copy.deepcopy(self._config)
            del candidate.saved_credentials[name]
            # Clear active credential if it's the one being deleted
            if candidate.active_credential_name == name:
                candidate.active_credential_name = None
            return self.save(candidate)
        return False
    
    def load_credential(self, name: str) -> bool:
        """Load a saved credential into active LLM config"""
        credential = self.get_credential(name)
        if credential:
            candidate = copy.deepcopy(self._config)
            self._apply_llm_credential(candidate, name, credential)
            return self.save(candidate)
        return False
    
    def export_safe(self) -> Dict[str, Any]:
        """Export configuration with sensitive data masked"""
        config = self.get()
        
        # Export saved credentials with masked API keys
        safe_creds = {}
        for name, cred in config.saved_credentials.items():
            safe_creds[name] = {
                'name': cred.name,
                'provider': cred.provider,
                'api_key': '' if is_unset_secret(cred.api_key) else MASKED_SECRET,
                'model': cred.model,
                'endpoint_url': cred.endpoint_url,
                'max_tokens': cred.max_tokens,
                'temperature': cred.temperature,
                'auto_tune': cred.auto_tune,
                'context_window': cred.context_window,
                'request_timeout': cred.request_timeout,
                'reasoning_effort': cred.reasoning_effort,
            }
        
        # Export saved MCP configs with masked tokens
        safe_mcp_configs = {}
        for name, mcp_config in config.saved_mcp_configs.items():
            safe_mcp_configs[name] = {
                'name': mcp_config.name,
                'url': mcp_config.url,
                'token': '' if is_unset_secret(mcp_config.token) else MASKED_SECRET,
                'verify_ssl': mcp_config.verify_ssl,
                'ca_bundle_path': mcp_config.ca_bundle_path,
                'description': mcp_config.description
            }

        safe_capabilities = {
            name: asdict(capability)
            for name, capability in config.capabilities.items()
        }
        
        return {
            'mcp': {
                'url': config.mcp.url,
                'token': '' if is_unset_secret(config.mcp.token) else MASKED_SECRET,
                'verify_ssl': config.mcp.verify_ssl,
                'ca_bundle_path': config.mcp.ca_bundle_path
            },
            'llm': {
                'provider': config.llm.provider,
                'api_key': '' if is_unset_secret(config.llm.api_key) else MASKED_SECRET,
                'model': config.llm.model,
                'endpoint_url': config.llm.endpoint_url,
                'max_tokens': config.llm.max_tokens,
                'temperature': config.llm.temperature,
                'auto_tune': config.llm.auto_tune,
                'context_window': config.llm.context_window,
                'request_timeout': config.llm.request_timeout,
                'reasoning_effort': config.llm.reasoning_effort,
            },
            'saved_credentials': safe_creds,
            'saved_mcp_configs': safe_mcp_configs,
            'capabilities': safe_capabilities,
            'active_credential_name': config.active_credential_name,
            'active_mcp_config_name': config.active_mcp_config_name,
            'server': {
                'port': config.server.port,
                'host': config.server.host,
                'cors_origins': config.server.cors_origins,
                'trusted_hosts': config.server.trusted_hosts,
                'debug_mode': config.server.debug_mode,
            },
            'security': {
                'auth_enabled': config.security.auth_enabled,
                'auth_provider': config.security.auth_provider,
                'external_api_enabled': config.security.external_api_enabled,
                'external_mcp_enabled': config.security.external_mcp_enabled,
                'external_api_rate_limit_requests': config.security.external_api_rate_limit_requests,
                'external_api_rate_limit_window_seconds': config.security.external_api_rate_limit_window_seconds,
                'external_mcp_rate_limit_requests': config.security.external_mcp_rate_limit_requests,
                'external_mcp_rate_limit_window_seconds': config.security.external_mcp_rate_limit_window_seconds,
                'session_timeout_minutes': config.security.session_timeout_minutes,
                'password_min_length': config.security.password_min_length,
                'require_password_reset_on_first_login': config.security.require_password_reset_on_first_login,
                'oidc': {
                    'issuer_url': config.security.oidc.issuer_url,
                    'client_id': config.security.oidc.client_id,
                    'client_secret': '***' if config.security.oidc.client_secret else '',
                    'client_secret_configured': bool(config.security.oidc.client_secret),
                    'audience': config.security.oidc.audience,
                    'scopes': list(config.security.oidc.scopes or []),
                    'username_claim': config.security.oidc.username_claim,
                    'email_claim': config.security.oidc.email_claim,
                    'role_claim': config.security.oidc.role_claim,
                    'default_role': config.security.oidc.default_role,
                    'mcp_assignment_claim': config.security.oidc.mcp_assignment_claim,
                },
            },
            'version': config.version
        }
    
    # MCP Configuration Vault Management
    def resolve_mcp_verification(self, name: Optional[str], url: str, verify_ssl: Optional[bool]) -> bool:
        """Only reuse a saved TLS exception for the same named connection."""
        if verify_ssl is not None:
            return verify_ssl is not False
        saved = self.get_mcp_config(str(name or "").strip())
        if saved and _same_endpoint(url, saved.url):
            return saved.verify_ssl is not False
        return True

    def save_mcp_config(self, name: str, url: str, token: str, 
                       verify_ssl: Optional[bool] = None, ca_bundle_path: Optional[str] = None,
                       description: Optional[str] = None, activate: bool = False,
                       *, fallback_profile: Optional[str] = None) -> bool:
        """Save a named MCP configuration.

        A blank or masked token keeps the token already stored under this name, or the
        active token when the profile points at the active server URL.
        """
        name = str(name or "").strip()
        if not name:
            self.last_save_error = "MCP configuration name is required"
            return False
        if is_unset_secret(token):
            token = self.resolve_mcp_token(name, url, fallback_profile=fallback_profile)
        token = clean_secret(token)
        mcp_config = MCPCredential(
            name=name,
            url=url,
            token=token,
            verify_ssl=self.resolve_mcp_verification(name, url, verify_ssl),
            ca_bundle_path=ca_bundle_path,
            description=description
        )
        candidate = copy.deepcopy(self._config)
        candidate.saved_mcp_configs[name] = mcp_config
        if activate:
            self._apply_mcp_profile(candidate, name, mcp_config)
        return self.save(candidate)

    def resolve_mcp_token(self, name: Optional[str], url: Any, *, fallback_profile: Optional[str] = None) -> str:
        return self.resolve_mcp_token_with_source(name, url, fallback_profile=fallback_profile)[0]

    def resolve_mcp_token_with_source(
        self, name: Optional[str], url: Any, *, fallback_profile: Optional[str] = None
    ) -> Tuple[str, str]:
        """Return the token to use for a blank/masked entry and where it came from ("saved", "active", or "")."""
        existing = self._config.saved_mcp_configs.get(str(name or "").strip())
        if existing is not None and not is_unset_secret(existing.token):
            return existing.token, "saved"
        assigned = self._config.saved_mcp_configs.get(fallback_profile)
        if assigned is not None and _same_endpoint(url, assigned.url) and not is_unset_secret(assigned.token):
            return assigned.token, "active"
        active = self._config.mcp
        if _same_endpoint(url, active.url) and not is_unset_secret(active.token):
            return active.token, "active"
        return "", ""

    @staticmethod
    def _apply_mcp_profile(config: AppConfig, name: str, mcp_config: MCPCredential) -> None:
        config.mcp.url = mcp_config.url
        config.mcp.token = "" if is_unset_secret(mcp_config.token) else mcp_config.token
        config.mcp.verify_ssl = mcp_config.verify_ssl
        config.mcp.ca_bundle_path = mcp_config.ca_bundle_path
        config.active_mcp_config_name = name
    
    def get_mcp_config(self, name: str) -> Optional[MCPCredential]:
        """Get a saved MCP configuration by name"""
        return self._config.saved_mcp_configs.get(name)
    
    def list_mcp_configs(self) -> Dict[str, MCPCredential]:
        """List all saved MCP configurations"""
        return self._config.saved_mcp_configs.copy()
    
    def delete_mcp_config(self, name: str) -> bool:
        """Delete a saved MCP configuration"""
        if name in self._config.saved_mcp_configs:
            candidate = copy.deepcopy(self._config)
            del candidate.saved_mcp_configs[name]
            # Clear active config if it's the one being deleted
            if candidate.active_mcp_config_name == name:
                candidate.active_mcp_config_name = None
            return self.save(candidate)
        return False
    
    def load_mcp_config(self, name: str) -> bool:
        """Load a saved MCP configuration into active MCP config"""
        mcp_config = self.get_mcp_config(name)
        if mcp_config:
            candidate = copy.deepcopy(self._config)
            self._apply_mcp_profile(candidate, name, mcp_config)
            return self.save(candidate)
        return False
