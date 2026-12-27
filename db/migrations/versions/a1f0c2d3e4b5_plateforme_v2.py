"""Plateforme v2 : rôles et sessions, audit, configuration, T1, RAG et assistant.

Les données existantes sont conservées. Les comptes déjà présents deviennent administrateurs,
car ils avaient accès à toutes les opérations avant l'arrivée des rôles.

Revision ID: a1f0c2d3e4b5
Revises: 71a21c41e2c6
"""

import sqlalchemy as sa
from alembic import op
from vpp_common.models import Base

revision = "a1f0c2d3e4b5"
down_revision = "71a21c41e2c6"
branch_labels = None
depends_on = None

NOUVELLES = [
    "auth_session",
    "refresh_token",
    "audit_log",
    "scoring_config",
    "score_snapshot",
    "cve_classification",
    "document",
    "conversation",
    "chat_message",
]
LECTURE = [
    "cve",
    "cve_cwe",
    "cve_product",
    "cwe_catalog",
    "asset",
    "asset_component",
    "finding",
    "finding_score",
    "score_snapshot",
    "cve_classification",
    "document",
    "ingestion_run",
]


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    # api_user pouvait déjà exister (créée par l'ancien script create_user)
    op.execute("""CREATE TABLE IF NOT EXISTS api_user (
        username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now())""")
    op.add_column("api_user", sa.Column("role", sa.String(16), nullable=False, server_default="lecteur"))
    op.add_column("api_user", sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"))
    op.add_column("api_user", sa.Column("last_login_at", sa.DateTime(timezone=True)))
    op.create_check_constraint("ck_api_user_role", "api_user", "role IN ('admin','analyste','lecteur')")
    op.execute("UPDATE api_user SET role = 'admin'")

    op.add_column("finding", sa.Column("evidence", sa.dialects.postgresql.JSONB()))
    op.add_column(
        "finding_score",
        sa.Column("missing_data", sa.dialects.postgresql.JSONB(), nullable=False, server_default="[]"),
    )

    Base.metadata.create_all(op.get_bind(), tables=[Base.metadata.tables[t] for t in NOUVELLES])

    op.execute("CREATE INDEX ix_cve_description_trgm ON cve USING gin (description_en gin_trgm_ops)")
    op.execute("CREATE INDEX ix_cve_id_trgm ON cve USING gin (cve_id gin_trgm_ops)")
    op.execute("CREATE INDEX ix_cve_cvss3_score ON cve (cvss3_score DESC NULLS LAST, cve_id)")
    op.execute("CREATE INDEX ix_cve_published_desc ON cve (published DESC, cve_id)")
    op.execute("CREATE INDEX ix_cve_epss_desc ON cve (epss_score DESC NULLS LAST, cve_id)")

    # Rôle des agents IA : SELECT uniquement, et jamais sur les comptes, sessions ou conversations
    op.execute("""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vpp_lecture') THEN
            CREATE ROLE vpp_lecture NOLOGIN; END IF; END $$""")
    op.execute("GRANT vpp_lecture TO CURRENT_USER")
    op.execute("GRANT USAGE ON SCHEMA public TO vpp_lecture")
    op.execute(f"GRANT SELECT ON {', '.join(LECTURE)} TO vpp_lecture")


def downgrade() -> None:
    op.execute(f"REVOKE ALL ON {', '.join(LECTURE)} FROM vpp_lecture")
    op.execute("REVOKE USAGE ON SCHEMA public FROM vpp_lecture")
    for index in (
        "ix_cve_description_trgm",
        "ix_cve_id_trgm",
        "ix_cve_cvss3_score",
        "ix_cve_published_desc",
        "ix_cve_epss_desc",
    ):
        op.execute(f"DROP INDEX IF EXISTS {index}")
    for table in reversed(NOUVELLES):
        op.drop_table(table)
    op.drop_column("finding_score", "missing_data")
    op.drop_column("finding", "evidence")
    op.drop_constraint("ck_api_user_role", "api_user")
    for colonne in ("last_login_at", "is_active", "role"):
        op.drop_column("api_user", colonne)
