"""Verschluesselung der Registry-Passwoerter (Fernet, Schluessel aus M3_CREDENTIALS_KEY)."""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from . import config


class CredentialsError(RuntimeError):
    pass


def available() -> bool:
    return len(config.CREDENTIALS_KEY) >= config.MIN_CREDENTIALS_KEY_LENGTH


def _fernet() -> Fernet:
    if not available():
        raise CredentialsError(f"M3_CREDENTIALS_KEY fehlt oder ist kuerzer als {config.MIN_CREDENTIALS_KEY_LENGTH} "
                               "Zeichen. Ohne Schluessel lassen sich nur oeffentliche Images scannen.")
    # Fernet braucht genau 32 Byte; so darf der Wert in der .env eine beliebige lange Zufallszeichenkette sein
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(config.CREDENTIALS_KEY.encode()).digest()))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise CredentialsError("Gespeichertes Passwort laesst sich nicht entschluesseln "
                               "(M3_CREDENTIALS_KEY geaendert?). Bitte neu eingeben.") from exc
