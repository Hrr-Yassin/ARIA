"""Index typed mission cognition and other team ledger projections."""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_decision_team_collection_sequence", "decision_logs",
        ["session_id", "user_id", sa.text("(metadata ->> 'collection')"),
         sa.text("((metadata ->> 'sequence')::integer)")],
        postgresql_where=sa.text("decision_type IN ('team_event', 'mission_cognition_event')"),
    )


def downgrade() -> None:
    op.drop_index("ix_decision_team_collection_sequence", table_name="decision_logs")
