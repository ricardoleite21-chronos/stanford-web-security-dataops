"""Configuração local; não aceita domínios remotos nem chaves embutidas."""

from dataclasses import dataclass
import os
from pathlib import Path
from cryptography.fernet import Fernet


@dataclass(frozen=True)
class Settings:
    db_url: str = "sqlite:///data/gateway.sqlite"
    key_file: Path = Path(".local/mfa.key")
    secure_cookie: bool = False
    session_seconds: int = 1800
    login_window: int = 300
    allowed_hosts: tuple = ("localhost", "127.0.0.1", "::1")

    @classmethod
    def from_env(cls):
        return cls(
            db_url=os.getenv("GATEWAY_DB_URL", "sqlite:///data/gateway.sqlite"),
            key_file=Path(os.getenv("GATEWAY_KEY_FILE", ".local/mfa.key")),
            secure_cookie=os.getenv("GATEWAY_TLS", "0") == "1",
        )

    def cipher(self, create=False):
        path = self.key_file
        if create and not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(Fernet.generate_key())
            except FileExistsError:
                pass
        if not path.exists():
            raise RuntimeError("Execute python -m gateway.bootstrap demo antes de iniciar.")
        return Fernet(path.read_bytes().strip())
