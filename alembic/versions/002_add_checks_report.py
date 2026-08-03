"""add checks_report to scans

Revision ID: 002
Revises: 001
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "002"
down_revision: Union[str, None] = "001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "scans" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("scans")}
        if "checks_report" not in cols:
            op.add_column("scans", sa.Column("checks_report", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "checks_report")
