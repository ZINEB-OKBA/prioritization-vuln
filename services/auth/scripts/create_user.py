"""Crée un compte, ou change son mot de passe et son rôle.

docker compose run --rm auth python scripts/create_user.py
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # le dossier du service, /app dans le conteneur

from auth_service.passwords import hash_password  # noqa: E402
from sqlalchemy import text  # noqa: E402
from vpp_common.db import audit, engine  # noqa: E402
from vpp_common.security import ROLES  # noqa: E402

username = input("Nom d'utilisateur : ").strip()
role = input("Rôle (admin, analyste, lecteur) [admin] : ").strip() or "admin"
if role not in ROLES or not username:
    sys.exit("Nom vide ou rôle inconnu")
password = getpass.getpass("Mot de passe (non affiché, 12 caractères minimum) : ")
if len(password) < 12:
    sys.exit("Mot de passe trop court (12 caractères minimum)")

with engine().begin() as conn:
    conn.execute(
        text("""
        INSERT INTO api_user (username, password_hash, role) VALUES (:u, :h, :r)
        ON CONFLICT (username) DO UPDATE
        SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role, is_active = true
    """),
        {"u": username, "h": hash_password(password), "r": role},
    )
    conn.execute(text("UPDATE auth_session SET revoked_at = now() WHERE username = :u"), {"u": username})
audit("auth", username, "utilisateur_cree_en_ligne_de_commande", username, role=role)
print(f"Compte « {username} » ({role}) enregistré.")
