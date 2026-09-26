"""Tasks 12-14 schema deltas: webhook provenance, reconciliation verdicts,
refund ceiling enforcement.

Adds, on top of the Task 09 initial schema:

* ``webhook_events.payload_hash`` — the SHA-256 of the raw body. Only a redacted
  copy of the body is retained, so the hash is what proves what was received
  (Task 12 / §13).
* a partial UNIQUE index on ``(provider_id, provider_event_id)`` — the hard
  database backstop for replay protection (Task 12 / §14). The service-level
  duplicate check sits in front of it; this is what makes a duplicate
  *structurally* impossible rather than merely usually caught.
* ``reconciliation_records.{provider_transaction_id, discrepancy, resolved_at}``
  plus a partial index on unresolved rows — so an amount mismatch flagged for
  human review is a queryable work queue (Task 13 / §16).
* ``refunds.provider_refund_id`` — lets a refund webhook or refund
  reconciliation find the local row (Task 14 / §17).
* **The refund-ceiling rule at the data layer** (Task 14 / §17): a trigger that
  raises when the sum of a payment's non-failed refunds would exceed its
  captured amount. A plain CHECK constraint cannot express a cross-row SUM, so
  this is a constraint trigger; it runs for every INSERT/UPDATE on ``refunds``
  and takes a row lock on the parent payment, which is what makes two concurrent
  partial refunds serialize instead of both passing their own read. The refund
  service enforces the same rule in application code — defense in depth, per the
  task's explicit "not either/or".
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_webhook_recon_refund"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


# The statuses that do NOT consume refund headroom. A FAILED or REVERSED refund
# returned no money, so it must not block a later, legitimate refund.
_NON_CONSUMING = "('FAILED', 'REVERSED')"

REFUND_CEILING_FUNCTION = f"""
CREATE OR REPLACE FUNCTION enforce_refund_ceiling() RETURNS TRIGGER AS $$
DECLARE
    captured    NUMERIC(19, 2);
    refunded    NUMERIC(19, 2);
BEGIN
    -- Lock the parent payment row FIRST. Two concurrent refunds for the same
    -- payment therefore serialize here, so the SUM below cannot be computed
    -- against a stale snapshot (the over-refund race).
    SELECT captured_amount INTO captured
      FROM payments
     WHERE id = NEW.payment_id
       FOR UPDATE;

    IF captured IS NULL THEN
        RAISE EXCEPTION
            'refund % references payment % which does not exist',
            NEW.id, NEW.payment_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    SELECT COALESCE(SUM(amount), 0) INTO refunded
      FROM refunds
     WHERE payment_id = NEW.payment_id
       AND id <> NEW.id
       AND status NOT IN {_NON_CONSUMING};

    IF NEW.status NOT IN {_NON_CONSUMING} THEN
        refunded := refunded + NEW.amount;
    END IF;

    IF refunded > captured THEN
        RAISE EXCEPTION
            'refund ceiling exceeded for payment %: refunds would total % but only % was captured',
            NEW.payment_id, refunded, captured
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""

REFUND_CEILING_TRIGGER = """
CREATE TRIGGER trg_refunds_ceiling
    BEFORE INSERT OR UPDATE OF amount, status, payment_id ON refunds
    FOR EACH ROW
    EXECUTE FUNCTION enforce_refund_ceiling();
"""


def upgrade() -> None:
    # --- Task 12: webhook provenance + replay backstop --------------------
    op.add_column(
        "webhook_events", sa.Column("payload_hash", sa.String(length=64), nullable=True)
    )
    op.create_index(
        "uq_webhook_events_provider_event_id",
        "webhook_events",
        ["provider_id", "provider_event_id"],
        unique=True,
        postgresql_where=sa.text("provider_event_id IS NOT NULL"),
    )

    # --- Task 13: reconciliation verdicts --------------------------------
    op.add_column(
        "reconciliation_records",
        sa.Column("provider_transaction_id", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "reconciliation_records", sa.Column("discrepancy", sa.Text(), nullable=True)
    )
    op.add_column(
        "reconciliation_records",
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_reconciliation_provider_transaction_id",
        "reconciliation_records",
        ["provider_transaction_id"],
        unique=False,
    )
    op.create_index(
        "ix_reconciliation_unresolved",
        "reconciliation_records",
        ["tenant_id", "created_at"],
        unique=False,
        postgresql_where=sa.text("resolved_at IS NULL"),
    )
    op.create_check_constraint(
        "ck_reconciliation_actual_nonnegative",
        "reconciliation_records",
        "actual_amount IS NULL OR actual_amount >= 0",
    )

    # --- Task 14: refund provenance + the ceiling rule -------------------
    op.add_column(
        "refunds", sa.Column("provider_refund_id", sa.String(length=255), nullable=True)
    )
    op.create_index(
        "ix_refunds_provider_refund_id", "refunds", ["provider_refund_id"], unique=False
    )
    op.execute(REFUND_CEILING_FUNCTION)
    op.execute(REFUND_CEILING_TRIGGER)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_refunds_ceiling ON refunds")
    op.execute("DROP FUNCTION IF EXISTS enforce_refund_ceiling()")
    op.drop_index("ix_refunds_provider_refund_id", table_name="refunds")
    op.drop_column("refunds", "provider_refund_id")

    op.drop_constraint(
        "ck_reconciliation_actual_nonnegative",
        "reconciliation_records",
        type_="check",
    )
    op.drop_index("ix_reconciliation_unresolved", table_name="reconciliation_records")
    op.drop_index(
        "ix_reconciliation_provider_transaction_id",
        table_name="reconciliation_records",
    )
    op.drop_column("reconciliation_records", "resolved_at")
    op.drop_column("reconciliation_records", "discrepancy")
    op.drop_column("reconciliation_records", "provider_transaction_id")

    op.drop_index("uq_webhook_events_provider_event_id", table_name="webhook_events")
    op.drop_column("webhook_events", "payload_hash")
