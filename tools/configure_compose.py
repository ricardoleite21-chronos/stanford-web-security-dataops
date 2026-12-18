"""Gera arquivo .env local para o Compose, sem imprimir a senha."""

from pathlib import Path
from secrets import token_urlsafe


def main():
    path = Path(".env")
    secret = token_urlsafe(32)
    with path.open("x", encoding="utf-8") as f:
        f.write(f"POSTGRES_PASSWORD={secret}\nGATEWAY_DB_URL=postgresql+psycopg://gateway:{secret}@db:5432/gateway\n")
    path.chmod(0o600)
    print("Arquivo .env local criado (não publique).")


if __name__ == "__main__":
    main()
