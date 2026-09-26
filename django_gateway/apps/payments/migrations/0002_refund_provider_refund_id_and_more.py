"""Task 14 — refund provenance and the refund-ceiling rule at the data layer.

The trigger here is the Django-side half of the SAME rule the Alembic migration
``0002_webhook_recon_refund`` installs, so both gateways run against a database
that structurally refuses an over-refund (``docs/06_SCHEMA_PARITY.md``). The SQL
is identical on purpose: it is one rule, expressed once, applied to one schema
from two migration tools.

A plain CHECK constraint cannot express a cross-row SUM, so this is a trigger. It
locks the parent payment row before summing, which is what makes two concurrent
partial refunds serialize rather than each passing against its own stale read.
The refund service enforces the same ceiling in application code — defense in
depth, per Task 14's explicit "not either/or".
"""

from django.db import migrations, models

# Statuses that do NOT consume refund headroom: a FAILED or REVERSED refund
# returned no money, so it must not block a later legitimate refund.
_NON_CONSUMING = "('FAILED', 'REVERSED')"

REFUND_CEILING_FUNCTION = f"""
CREATE OR REPLACE FUNCTION enforce_refund_ceiling() RETURNS TRIGGER AS $$
DECLARE
    captured    NUMERIC(19, 2);
    refunded    NUMERIC(19, 2);
BEGIN
    -- Lock the parent payment row FIRST so concurrent refunds serialize here.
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

DROP_TRIGGER = """
DROP TRIGGER IF EXISTS trg_refunds_ceiling ON refunds;
DROP FUNCTION IF EXISTS enforce_refund_ceiling();
"""


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0001_initial'),
        ('merchants', '0001_initial'),
        ('payments', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='refund',
            name='provider_refund_id',
            field=models.CharField(blank=True, max_length=255, null=True),
        ),
        migrations.AddIndex(
            model_name='refund',
            index=models.Index(
                fields=['provider_refund_id'], name='ix_refunds_provider_refund_id'
            ),
        ),
        migrations.RunSQL(
            sql=REFUND_CEILING_FUNCTION + REFUND_CEILING_TRIGGER,
            reverse_sql=DROP_TRIGGER,
        ),
    ]
