"""
Schéma PostgreSQL de la plateforme (SQLAlchemy 2).

Tables :
- cve            : une ligne par CVE (scores CVSS, SSVC, EPSS, KEV en colonnes pour un scoring rapide)
- cve_cwe        : relation CVE <-> CWE (une CVE peut avoir plusieurs CWE)
- cve_product    : relation CVE <-> produit (vendor, product)
- cwe_catalog    : catalogue MITRE des faiblesses (base documentaire du RAG)
- asset          : actifs de l'organisation (criticité, exposition, environnement)
- asset_component: composants logiciels de chaque actif (issus du SBOM)
- finding        : vulnérabilité détectée sur un composant + statut de traitement
- finding_score  : décision SSVC, score 0-100 et explication de chaque finding
- ingestion_run  : journal de chaque chargement (traçabilité)
- api_user, auth_session, refresh_token, audit_log : comptes, sessions et journal d'audit
- scoring_config, score_snapshot : configuration versionnée et historique des décisions
- cve_classification : classe de sévérité prédite par le modèle T1
- document       : unités documentaires du RAG et leurs embeddings
- conversation, chat_message : historique de l'assistant et traces des agents
"""

from datetime import date, datetime
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Cve(Base):
    __tablename__ = "cve"
    __table_args__ = (
        CheckConstraint("cvss3_score IS NULL OR cvss3_score BETWEEN 0 AND 10", name="ck_cve_cvss3_range"),
        CheckConstraint("cvss4_score IS NULL OR cvss4_score BETWEEN 0 AND 10", name="ck_cve_cvss4_range"),
        CheckConstraint("epss_score IS NULL OR epss_score BETWEEN 0 AND 1", name="ck_cve_epss_range"),
        CheckConstraint(
            "epss_percentile IS NULL OR epss_percentile BETWEEN 0 AND 1", name="ck_cve_epss_pct_range"
        ),
    )

    # Identité et cycle de vie
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    published: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    published_year: Mapped[int] = mapped_column(SmallInteger, index=True)
    last_modified: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    vuln_status: Mapped[str] = mapped_column(String(32), index=True)
    source_identifier: Mapped[str | None] = mapped_column(String(255))
    source_file: Mapped[str | None] = mapped_column(String(64))

    # Texte (NLP, embeddings)
    description_en: Mapped[str] = mapped_column(Text)
    is_disputed: Mapped[bool] = mapped_column(Boolean, default=False)
    desc_group: Mapped[str] = mapped_column(String(16), index=True)

    # Gravité technique
    cvss3_score: Mapped[float | None] = mapped_column(Float)
    cvss3_severity: Mapped[str | None] = mapped_column(String(10), index=True)
    cvss3_vector: Mapped[str | None] = mapped_column(String(100))
    cvss3_source: Mapped[str | None] = mapped_column(String(8))  # nvd | cna
    cvss3_missing: Mapped[bool] = mapped_column(Boolean, index=True)
    has_nvd_analysis: Mapped[bool] = mapped_column(Boolean)
    cvss4_score: Mapped[float | None] = mapped_column(Float)
    cvss4_severity: Mapped[str | None] = mapped_column(String(10))

    # Faiblesse principale (détail complet dans cve_cwe)
    cwe_main: Mapped[str | None] = mapped_column(String(20), index=True)
    cwe_count: Mapped[int] = mapped_column(SmallInteger, default=0)

    # Produits (détail complet dans cve_product)
    products_source: Mapped[str | None] = mapped_column(String(16))
    n_cpe_match: Mapped[int] = mapped_column(Integer, default=0)

    # SSVC (CISA)
    ssvc_exploitation: Mapped[str | None] = mapped_column(String(10), index=True)
    ssvc_automatable: Mapped[str | None] = mapped_column(String(10))
    ssvc_technical_impact: Mapped[str | None] = mapped_column(String(10))

    # Références
    n_references: Mapped[int] = mapped_column(SmallInteger, default=0)
    ref_has_exploit: Mapped[bool] = mapped_column(Boolean, default=False)
    ref_has_patch: Mapped[bool] = mapped_column(Boolean, default=False)
    ref_has_vendor_advisory: Mapped[bool] = mapped_column(Boolean, default=False)

    # Menace (EPSS, CISA KEV)
    epss_score: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float, index=True)
    epss_date: Mapped[date | None] = mapped_column(Date)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    kev_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)

    # Qualité et traçabilité
    flag_dates_incoherentes: Mapped[bool] = mapped_column(Boolean, default=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    cwes: Mapped[list["CveCwe"]] = relationship(back_populates="cve", cascade="all, delete-orphan")
    products: Mapped[list["CveProduct"]] = relationship(back_populates="cve", cascade="all, delete-orphan")


class CveCwe(Base):
    __tablename__ = "cve_cwe"

    cve_id: Mapped[str] = mapped_column(ForeignKey("cve.cve_id", ondelete="CASCADE"), primary_key=True)
    cwe_id: Mapped[str] = mapped_column(String(20), primary_key=True, index=True)

    cve: Mapped[Cve] = relationship(back_populates="cwes")


class CveProduct(Base):
    __tablename__ = "cve_product"
    __table_args__ = (Index("ix_cve_product_vendor_product", "vendor", "product"),)

    cve_id: Mapped[str] = mapped_column(ForeignKey("cve.cve_id", ondelete="CASCADE"), primary_key=True)
    vendor: Mapped[str] = mapped_column(Text, primary_key=True)
    product: Mapped[str] = mapped_column(Text, primary_key=True)

    cve: Mapped[Cve] = relationship(back_populates="products")


class CweCatalog(Base):
    __tablename__ = "cwe_catalog"

    cwe_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    name: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)


class Asset(Base):
    """Un actif de l'organisation : application, API, service."""

    __tablename__ = "asset"
    __table_args__ = (
        CheckConstraint("criticality IN ('low','medium','high','critical')", name="ck_asset_criticality"),
        CheckConstraint("exposure IN ('internet','internal','isolated')", name="ck_asset_exposure"),
        CheckConstraint("environment IN ('production','staging','development')", name="ck_asset_environment"),
    )

    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    asset_type: Mapped[str | None] = mapped_column(String(255))
    environment: Mapped[str] = mapped_column(String(16))
    exposure: Mapped[str] = mapped_column(String(16))
    criticality: Mapped[str] = mapped_column(String(16))
    owner: Mapped[str | None] = mapped_column(String(255))
    sbom_file: Mapped[str | None] = mapped_column(Text)
    sbom_imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    components: Mapped[list["AssetComponent"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class AssetComponent(Base):
    """Un composant logiciel (bibliothèque, paquet) présent dans un actif, issu du SBOM."""

    __tablename__ = "asset_component"
    __table_args__ = (UniqueConstraint("asset_id", "ecosystem", "name", "version", name="uq_component"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("asset.asset_id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(32))  # type du purl : pypi, npm, maven, golang...
    name: Mapped[str] = mapped_column(Text)
    version: Mapped[str] = mapped_column(String(128))
    purl: Mapped[str | None] = mapped_column(Text)
    cpe: Mapped[str | None] = mapped_column(Text)

    asset: Mapped[Asset] = relationship(back_populates="components")
    findings: Mapped[list["Finding"]] = relationship(back_populates="component", cascade="all, delete-orphan")


class Finding(Base):
    """Une vulnérabilité détectée sur un composant d'un actif (avec son statut de traitement)."""

    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("component_id", "vuln_key", name="uq_finding"),
        CheckConstraint(
            "status IN ('open','in_progress','fixed','accepted','false_positive')", name="ck_finding_status"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    component_id: Mapped[int] = mapped_column(
        ForeignKey("asset_component.id", ondelete="CASCADE"), index=True
    )
    asset_id: Mapped[str] = mapped_column(ForeignKey("asset.asset_id", ondelete="CASCADE"), index=True)
    vuln_key: Mapped[str] = mapped_column(String(64))  # CVE si connue, sinon identifiant OSV/GHSA
    cve_id: Mapped[str | None] = mapped_column(
        String(32), index=True
    )  # jointure avec cve (pas de FK : la CVE peut être hors de notre base)
    source_id: Mapped[str] = mapped_column(
        String(64)
    )  # identifiant de l'avis OSV (GHSA-..., PYSEC-..., GO-...)
    evidence: Mapped[dict | None] = mapped_column(JSONB)  # justification : plage affectée, source, date
    in_cve_table: Mapped[bool] = mapped_column(Boolean, default=False)
    fixed_version: Mapped[str | None] = mapped_column(String(128))
    match_method: Mapped[str] = mapped_column(String(32), default="osv_purl")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    component: Mapped[AssetComponent] = relationship(back_populates="findings")


class FindingScore(Base):
    """Résultat du moteur de priorisation pour une vulnérabilité d'un actif."""

    __tablename__ = "finding_score"

    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.id", ondelete="CASCADE"), primary_key=True)
    decision: Mapped[str] = mapped_column(String(16), index=True)  # act | attend | track_star | track
    decision_label: Mapped[str] = mapped_column(String(32))
    decision_rank: Mapped[int] = mapped_column(SmallInteger, index=True)  # 1 = le plus urgent
    rule_id: Mapped[str] = mapped_column(String(8))
    score: Mapped[float] = mapped_column(Float, index=True)  # 0-100
    exploitation: Mapped[str] = mapped_column(String(8))
    exposure_level: Mapped[str] = mapped_column(String(12))
    technical_impact: Mapped[str] = mapped_column(String(8))
    business_impact: Mapped[str] = mapped_column(String(8))
    factors: Mapped[list] = mapped_column(JSONB)  # contribution chiffrée de chaque facteur
    reasons: Mapped[list] = mapped_column(JSONB)  # explication en phrases
    missing_data: Mapped[list] = mapped_column(JSONB, server_default="[]")  # données absentes au calcul
    config_version: Mapped[int] = mapped_column(SmallInteger)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class IngestionRun(Base):
    __tablename__ = "ingestion_run"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="running")  # running | success | failed
    rows_in: Mapped[int | None] = mapped_column(Integer)
    rows_written: Mapped[int | None] = mapped_column(Integer)
    message: Mapped[str | None] = mapped_column(Text)


class ApiUser(Base):
    __tablename__ = "api_user"
    __table_args__ = (CheckConstraint("role IN ('admin','analyste','lecteur')", name="ck_api_user_role"),)

    username: Mapped[str] = mapped_column(Text, primary_key=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(16), server_default="lecteur")
    is_active: Mapped[bool] = mapped_column(Boolean, server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuthSession(Base):
    """Une connexion. La révoquer invalide immédiatement les jetons qui en dépendent."""

    __tablename__ = "auth_session"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    username: Mapped[str] = mapped_column(ForeignKey("api_user.username", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RefreshToken(Base):
    """Jeton de renouvellement à usage unique ; seule son empreinte est stockée."""

    __tablename__ = "refresh_token"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("auth_session.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    username: Mapped[str | None] = mapped_column(Text, index=True)
    service: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ScoringConfig(Base):
    """Versions de la configuration enregistrées depuis l'interface (sinon config/scoring.yaml)."""

    __tablename__ = "scoring_config"

    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB)
    author: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScoreSnapshot(Base):
    """Répartition des décisions à chaque calcul, pour les graphiques de suivi."""

    __tablename__ = "score_snapshot"

    run_id: Mapped[int] = mapped_column(ForeignKey("ingestion_run.id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    decision: Mapped[str] = mapped_column(String(16), primary_key=True)
    total: Mapped[int] = mapped_column(Integer)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CveClassification(Base):
    __tablename__ = "cve_classification"

    cve_id: Mapped[str] = mapped_column(ForeignKey("cve.cve_id", ondelete="CASCADE"), primary_key=True)
    classe: Mapped[str] = mapped_column(String(16), index=True)
    confiance: Mapped[float] = mapped_column(Float)
    vue_entrainement: Mapped[bool] = mapped_column(Boolean)  # la CVE faisait partie de l'apprentissage
    model_version: Mapped[str] = mapped_column(String(32))
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Document(Base):
    """Unité documentaire du RAG."""

    __tablename__ = "document"
    __table_args__ = (
        UniqueConstraint("source", "ref", "chunk", name="uq_document"),
        Index(
            "ix_document_embedding",
            "embedding",
            postgresql_using="hnsw",
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(16), index=True)  # cwe | cve
    ref: Mapped[str] = mapped_column(String(32), index=True)
    chunk: Mapped[int] = mapped_column(SmallInteger, server_default="0")
    title: Mapped[str] = mapped_column(Text)
    content: Mapped[str] = mapped_column(Text)
    url: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(32))
    embedding: Mapped[Any] = mapped_column(Vector(384))
    indexed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Conversation(Base):
    __tablename__ = "conversation"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    username: Mapped[str] = mapped_column(Text, index=True)
    title: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ChatMessage(Base):
    __tablename__ = "chat_message"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    conversation_id: Mapped[str] = mapped_column(
        ForeignKey("conversation.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String(16))  # user | assistant
    content: Mapped[str] = mapped_column(Text)
    meta: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # agents, sources, contexte, durées
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
