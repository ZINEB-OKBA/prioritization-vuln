from datetime import UTC, datetime, timedelta

import jwt
import pytest
from auth_service.config import settings
from auth_service.main import app
from fastapi.testclient import TestClient
from sqlalchemy import text
from vpp_common.db import engine, fetch

from .conftest import MDP

pytestmark = pytest.mark.integration


def connecter(nom="lecteur", mdp=MDP):
    c = TestClient(app)
    return c, c.post("/auth/login", data={"username": nom, "password": mdp})


def verifier(c, jeton):
    return c.get("/auth/verify", headers={"Authorization": f"Bearer {jeton}"}).status_code


def test_ancien_compte_admin_et_migre_vers_argon2id(jetons):
    c, r = connecter("ancien")
    assert r.json()["role"] == "admin"
    assert fetch("SELECT password_hash h FROM api_user WHERE username = 'ancien'")[0]["h"].startswith(
        "$argon2id$"
    )
    assert connecter("ancien")[1].status_code == 200


def test_cookie_de_renouvellement_protege(jetons):
    cookie = connecter()[1].headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/auth" in cookie


def test_renouvellement_et_detection_de_reutilisation(jetons):
    c, r = connecter()
    ancien = c.cookies["vpp_refresh"]
    jeton = c.post("/auth/refresh").json()["access_token"]
    assert c.cookies["vpp_refresh"] != ancien and verifier(c, jeton) == 200
    with engine().begin() as conn:  # dépasse la tolérance accordée aux onglets simultanés
        conn.execute(
            text("UPDATE refresh_token SET used_at = now() - interval '1 minute' WHERE used_at IS NOT NULL")
        )
    voleur = TestClient(app, cookies={"vpp_refresh": ancien})
    assert voleur.post("/auth/refresh").status_code == 401
    assert verifier(c, jeton) == 401  # toute la session est révoquée


def test_deconnexion_revoque_le_jeton(jetons):
    c, r = connecter()
    jeton = r.json()["access_token"]
    assert c.post("/auth/logout", headers={"Authorization": f"Bearer {jeton}"}).status_code == 204
    assert verifier(c, jeton) == 401


def test_jeton_expire_ou_falsifie(jetons):
    c, r = connecter()
    contenu = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    expire = contenu | {"exp": datetime.now(UTC) - timedelta(seconds=1)}
    assert verifier(c, jwt.encode(expire, settings.jwt_secret, "HS256")) == 401
    assert verifier(c, jwt.encode(contenu, "x" * 40, "HS256")) == 401
    assert verifier(c, jwt.encode(contenu, "", "none")) == 401


def test_blocage_apres_cinq_echecs(jetons):
    codes = [connecter("cible", "faux")[1].status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_gestion_des_comptes_reservee_aux_administrateurs(jetons):
    c = TestClient(app)
    for role in ("analyste", "lecteur"):
        assert c.get("/auth/users", headers=jetons[role]).status_code == 403
        assert c.get("/auth/audit", headers=jetons[role]).status_code == 403
    nouveau = {"username": "nouveau", "password": "trop court", "role": "lecteur"}
    assert c.post("/auth/users", json=nouveau, headers=jetons["admin"]).status_code == 422
    assert c.post("/auth/users", json=nouveau | {"password": MDP}, headers=jetons["admin"]).status_code == 201
    actions = [i["action"] for i in c.get("/auth/audit", headers=jetons["admin"]).json()["items"]]
    assert "utilisateur_cree" in actions


def test_desactiver_ferme_les_sessions_et_garde_un_admin(jetons):
    admin = TestClient(app)
    c, r = connecter("lecteur")
    admin.patch("/auth/users/lecteur", json={"is_active": False}, headers=jetons["admin"])
    assert verifier(c, r.json()["access_token"]) == 401 and connecter("lecteur")[1].status_code == 401
    assert (
        admin.patch("/auth/users/ancien", json={"role": "lecteur"}, headers=jetons["admin"]).status_code
        == 200
    )
    assert (
        admin.patch("/auth/users/admin", json={"role": "lecteur"}, headers=jetons["admin"]).status_code == 409
    )
