"""Cria três identidades sintéticas, senhas aleatórias e MFA administrativo."""

import argparse
from .config import Settings
from .db import DB
from .security import password_hash, token
import pyotp


def make_accounts(settings):
    cipher = settings.cipher(create=True)
    accounts = []
    credentials = []
    for username, role, team in [
        ("admin", "admin", "all"),
        ("operador", "operator", "retail"),
        ("consulta", "viewer", "supply"),
    ]:
        pw = token()
        secret = pyotp.random_base32() if role == "admin" else None
        accounts.append(
            dict(
                username=username,
                role=role,
                team=team,
                password_hash=password_hash(pw),
                mfa_cipher=cipher.encrypt(secret.encode()).decode() if secret else None,
                mfa_step=-1,
            )
        )
        credentials.append(dict(username=username, password=pw, totp=secret))
    return accounts, credentials


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["demo"])
    p.parse_args()
    settings = Settings.from_env()
    accounts, credentials = make_accounts(settings)
    DB(settings).seed(accounts)
    print("Credenciais locais geradas uma única vez. Não compartilhe nem publique.")
    for cred in credentials:
        print(f"Usuário: {cred['username']} | Senha: {cred['password']}")
        if cred["totp"]:
            print(f"  Segredo TOTP para cadastrar manualmente no autenticador: {cred['totp']}")
    print("Dados de demonstração exclusivamente fictícios.")


if __name__ == "__main__":
    main()
