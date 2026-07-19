"""add pdf_report_path to scans

Revision ID: 001
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if "scans" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("scans")}
        if "pdf_report_path" not in cols:
            op.add_column("scans", sa.Column("pdf_report_path", sa.String(512), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "pdf_report_path")
