"""add partial unique index for active scans

Revision ID: 003
Revises: 002
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text

revision: str = "003"
down_revision: Union[str, None] = "002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """
    Garantit au niveau base qu'un seul scan actif (PENDING/RUNNING) peut
    exister par (target_url, owner_id), via un index UNIQUE partiel
    PostgreSQL. Le guard applicatif (check-then-insert dans le router)
    reste en place pour le cas courant ; cet index couvre le cas de
    course (deux requêtes simultanées passant toutes deux le SELECT).

    Nettoyage défensif avant création de l'index : si des doublons actifs
    existent déjà (ne devrait pas arriver en usage normal), on garde le
    plus récent et on marque les autres ERROR, sinon CREATE INDEX échoue.
    """
    op.execute(
        text(
            """
            WITH ranked AS (
                SELECT id, ROW_NUMBER() OVER (
                    PARTITION BY owner_id, target_url
                    ORDER BY created_at DESC
                ) AS rn
                FROM scans
                WHERE status IN ('PENDING', 'RUNNING')
            )
            UPDATE scans
            SET status = 'ERROR',
                error_message = 'Scan clos automatiquement (doublon detecte lors de la migration 003)'
            WHERE id IN (SELECT id FROM ranked WHERE rn > 1)
            """
        )
    )

    op.create_index(
        "uq_active_scan_per_target_owner",
        "scans",
        ["target_url", "owner_id"],
        unique=True,
        postgresql_where=text("status IN ('PENDING', 'RUNNING')"),
    )


def downgrade() -> None:
    op.drop_index("uq_active_scan_per_target_owner", table_name="scans")
