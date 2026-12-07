"""Let the retained review outbox carry a plan revision request."""
from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("mission_review_jobs", sa.Column("kind", sa.String(24), nullable=False,
                                                  server_default="objective_check"))
    op.alter_column("mission_review_jobs", "objective_id", nullable=True)
    op.create_check_constraint(
        "ck_mission_review_job_target", "mission_review_jobs",
        "(kind = 'objective_check' AND objective_id IS NOT NULL) OR (kind = 'plan_rebuild' AND objective_id IS NULL)",
    )


def downgrade() -> None:
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM mission_review_jobs WHERE kind = 'plan_rebuild') THEN
                RAISE EXCEPTION 'Drain pending review plan revisions before downgrading';
            END IF;
        END
        $$;
    """)
    op.drop_constraint("ck_mission_review_job_target", "mission_review_jobs", type_="check")
    op.alter_column("mission_review_jobs", "objective_id", nullable=False)
    op.drop_column("mission_review_jobs", "kind")
