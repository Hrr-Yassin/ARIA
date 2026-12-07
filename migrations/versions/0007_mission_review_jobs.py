"""Persist delivery and reconciliation of local objective checks."""
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mission_review_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("session_id", sa.String(36), sa.ForeignKey("pentest_sessions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("objective_id", sa.String(100), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("delivery_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("ix_mission_review_jobs_session_id", "mission_review_jobs", ["session_id"])
    op.create_index("ix_mission_review_jobs_due", "mission_review_jobs", ["available_at", "id"])


def downgrade() -> None:
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM mission_review_jobs) THEN
                RAISE EXCEPTION 'Drain pending mission review checks before downgrading';
            END IF;
        END
        $$;
    """)
    op.drop_table("mission_review_jobs")
