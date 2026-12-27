"""Initial schema and LONGTEXT payload migration.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import LONGTEXT

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _payload_type(dialect_name: str):
    return LONGTEXT() if dialect_name == "mysql" else sa.Text()


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    dialect_name = bind.dialect.name
    payload_type = _payload_type(dialect_name)

    if not inspector.has_table("users"):
        op.create_table(
            "users",
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("email_index", sa.String(length=64), nullable=False),
            sa.Column("encrypted_email", sa.Text(), nullable=False),
            sa.Column("name", sa.String(length=100), nullable=False),
            sa.Column("salt", sa.String(length=64), nullable=False),
            sa.Column("verifier_hash", sa.Text(), nullable=False),
            sa.Column("secret_salt", sa.String(length=64), nullable=True),
            sa.Column("secret_verifier_hash", sa.Text(), nullable=True),
            sa.Column("record_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("storage_bytes", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("failed_attempts", sa.Integer(), nullable=True, server_default=sa.text("0")),
            sa.Column("lock_until", sa.DateTime(), nullable=True),
            sa.Column("secret_failed_attempts", sa.Integer(), nullable=True, server_default=sa.text("0")),
            sa.Column("secret_lock_until", sa.DateTime(), nullable=True),
            sa.Column("secret_reauthentication_required", sa.Boolean(), nullable=True, server_default=sa.text("0")),
            sa.Column("logout_cooldown_until", sa.DateTime(), nullable=True),
            sa.Column("last_remote_logout", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_users_email_index", "users", ["email_index"], unique=True)

    for table_name in ("normal_records", "secret_records"):
        if not inspector.has_table(table_name):
            op.create_table(
                table_name,
                sa.Column("id", sa.String(length=12), nullable=False),
                sa.Column("user_id", sa.String(length=36), nullable=False),
                sa.Column("encrypted_payload", payload_type, nullable=False),
                sa.Column("size", sa.Integer(), nullable=False, server_default=sa.text("0")),
                sa.Column("created_at", sa.DateTime(), server_default=sa.func.now(), nullable=True),
                sa.Column("updated_at", sa.DateTime(), nullable=True),
                sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
                sa.PrimaryKeyConstraint("id"),
            )
        elif dialect_name == "mysql":
            # Upgrade legacy databases created with TEXT instead of LONGTEXT.
            columns = {col["name"]: col for col in inspector.get_columns(table_name)}
            payload_col = columns.get("encrypted_payload")
            if payload_col is not None and not isinstance(payload_col["type"], LONGTEXT):
                op.execute(f"ALTER TABLE {table_name} MODIFY encrypted_payload LONGTEXT NOT NULL")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    for table_name in ("secret_records", "normal_records", "users"):
        if inspector.has_table(table_name):
            op.drop_table(table_name)
