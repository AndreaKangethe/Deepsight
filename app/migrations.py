"""Additive versioned migration for databases created by the prototype."""
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session
from .db import Base
from .models import AssetIdentifier, IdentityBlock, SchemaVersion


def _vulnerability_column_additions(dialect_name):
    return {
        "cvss_vector": "VARCHAR(256)",
        "cwe_ids": "JSON",
        "vendor_names": "JSON",
        "nvd_modified": "TIMESTAMP" if dialect_name == "postgresql" else "DATETIME",
    }


def upgrade(engine):
    Base.metadata.create_all(engine)
    columns = {column["name"] for column in inspect(engine).get_columns("users")}
    if "session_version" not in columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0"))
    vulnerability_columns = {column["name"] for column in inspect(engine).get_columns("vulnerabilities")}
    additions = _vulnerability_column_additions(engine.dialect.name)
    with engine.begin() as conn:
        for name, column_type in additions.items():
            if name not in vulnerability_columns:
                conn.execute(text(f"ALTER TABLE vulnerabilities ADD COLUMN {name} {column_type}"))
    with Session(engine) as db:
        if not db.get(SchemaVersion,1):
            db.add(SchemaVersion(version=1,description='Legacy DEEPSIGHT schema registered without rewriting data'))
            db.commit()
        if not db.get(SchemaVersion,2):
            existing={(b.asset_id,b.value) for b in db.query(IdentityBlock)}
            for aid,value in db.query(AssetIdentifier.asset_id,AssetIdentifier.value).filter(AssetIdentifier.kind=='hostname'):
                key=(aid,value.split('.')[0])
                if key not in existing:
                    db.add(IdentityBlock(asset_id=aid,kind='hostname_short',value=key[1]));existing.add(key)
            db.add(SchemaVersion(version=2,description='DEEPSIGHT 1.1.0: durable jobs, outbox and indexed hostname blocks'))
            db.commit()
        if not db.get(SchemaVersion, 3):
            db.add(SchemaVersion(version=3, description="DEEPSIGHT 1.1.2: revocable user sessions"))
            db.commit()
        if not db.get(SchemaVersion, 4):
            db.add(SchemaVersion(version=4, description="DEEPSIGHT: persist NVD features for KEV model evaluation"))
            db.commit()
