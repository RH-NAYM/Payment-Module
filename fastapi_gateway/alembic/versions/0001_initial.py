"""Initial payment gateway schema (Task 09)."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:

    op.create_table('currencies',
        sa.Column('code', sa.CHAR(3), , nullable=False, primary_key=True),
        sa.Column('name', sa.String(64), , nullable=False),
        sa.Column('precision', sa.Integer(), , nullable=False),
        sa.Column('symbol', sa.String(8), ),
        sa.Column('subunit', sa.String(32), ),
        sa.Column('is_active', sa.Boolean(), , server_default=sa.text('true'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
    )

    op.create_table('providers',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('name', sa.String(64), , nullable=False),
        sa.Column('provider_type', sa.String(32), , nullable=False),
        sa.Column('is_active', sa.Boolean(), , server_default=sa.text('true'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('name', name='uq_providers_name'),
    )

    op.create_table('tenants',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('name', sa.String(255), , nullable=False),
        sa.Column('code', sa.String(64), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
    )

    op.create_table('api_credentials',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('encrypted_secret', sa.LargeBinary(), , nullable=False),
        sa.Column('key_version', sa.String(64), , nullable=False),
        sa.Column('scope', sa.String(16), , nullable=False),
        sa.Column('is_active', sa.Boolean(), , server_default=sa.text('true'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('provider_id', 'scope', name='uq_api_credentials_provider_scope'),
    )

    op.create_table('api_keys',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('name', sa.String(128), , nullable=False),
        sa.Column('key_prefix', sa.String(16), ),
        sa.Column('hashed_secret', sa.String(255), , nullable=False),
        sa.Column('scopes', postgresql.JSONB(), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('hashed_secret', name='uq_api_keys_hashed_secret'),
    )

    op.create_table('applications',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('name', sa.String(255), , nullable=False),
        sa.Column('code', sa.String(64), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('tenant_id', 'code', name='uq_applications_tenant_id_code'),
    )

    op.create_table('audit_events',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('entity_type', sa.String(64), , nullable=False),
        sa.Column('entity_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('action', sa.String(64), , nullable=False),
        sa.Column('actor_id', sa.String(255), ),
        sa.Column('previous_state', sa.String(64), ),
        sa.Column('current_state', sa.String(64), ),
        sa.Column('details', postgresql.JSONB(), ),
        sa.Column('correlation_id', sa.String(255), ),
        sa.Column('occurred_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
    )

    op.create_table('customers',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('external_customer_id', sa.String(255), , nullable=False),
        sa.Column('email', sa.String(320), ),
        sa.Column('full_name', sa.String(255), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('tenant_id', 'external_customer_id', name='uq_customers_tenant_id_external_customer_id'),
    )

    op.create_table('idempotency_records',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('idem_key', sa.String(128), , nullable=False),
        sa.Column('operation', sa.String(64), , nullable=False),
        sa.Column('scope', sa.String(64), , nullable=False),
        sa.Column('fingerprint', sa.String(None), ),
        sa.Column('state', sa.String(32), , nullable=False),
        sa.Column('entity_type', sa.String(64), ),
        sa.Column('entity_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('result_ref', sa.String(None), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('tenant_id', 'idem_key', 'operation', name='uq_idempotency_tenant_key_operation'),
    )

    op.create_table('provider_accounts',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('scope', sa.String(16), , nullable=False),
        sa.Column('is_active', sa.Boolean(), , server_default=sa.text('true'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('tenant_id', 'provider_id', 'scope', name='uq_provider_accounts_tenant_provider_scope'),
    )

    op.create_table('users',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('email', sa.String(320), , nullable=False),
        sa.Column('full_name', sa.String(255), ),
        sa.Column('password_hash', sa.String(255), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('email', name='uq_users_email'),
    )

    op.create_table('webhook_events',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('provider_event_id', sa.String(255), ),
        sa.Column('provider_webhook_id', sa.String(255), ),
        sa.Column('event_type', sa.String(64), , nullable=False),
        sa.Column('payload', postgresql.JSONB(), ),
        sa.Column('signature', sa.String(None), ),
        sa.Column('received_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('processed_at', sa.DateTime(timezone=True), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.UniqueConstraint('provider_id', 'provider_webhook_id', name='uq_webhook_events_provider_webhook_id'),
    )

    op.create_table('oauth_clients',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('application_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('client_id', sa.String(128), , nullable=False),
        sa.Column('client_secret_hash', sa.String(255), , nullable=False),
        sa.Column('name', sa.String(128), , nullable=False),
        sa.Column('redirect_uris', postgresql.JSONB(), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('client_id', name='uq_oauth_clients_client_id'),
    )

    op.create_table('orders',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('customer_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('order_number', sa.String(128), , nullable=False),
        sa.Column('amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.UniqueConstraint('tenant_id', 'order_number', name='uq_orders_tenant_id_order_number'),
        sa.CheckConstraint('amount >= 0', name='ck_orders_amount_nonnegative'),
    )

    op.create_table('payment_methods',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('customer_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('method_type', sa.String(32), , nullable=False),
        sa.Column('method_ref', sa.String(255), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
    )

    op.create_table('payments',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('order_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('customer_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('captured_amount', sa.Numeric(19, 2), , server_default=sa.text('0'), nullable=False),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('previous_status', sa.String(32), ),
        sa.Column('provider_payment_id', sa.String(255), ),
        sa.Column('idempotency_key', sa.String(128), ),
        sa.Column('initiated_at', sa.DateTime(timezone=True), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.CheckConstraint('captured_amount <= amount', name='ck_payments_captured_le_amount'),
        sa.CheckConstraint('captured_amount >= 0', name='ck_payments_captured_amount_nonnegative'),
        sa.CheckConstraint('amount >= 0', name='ck_payments_amount_nonnegative'),
    )

    op.create_table('payment_attempts',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('payment_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('attempt_number', sa.Integer(), , nullable=False),
        sa.Column('provider_account_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('request_json', postgresql.JSONB(), ),
        sa.Column('response_json', postgresql.JSONB(), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.CheckConstraint('attempt_number >= 0', name='ck_payment_attempts_number_nonnegative'),
    )

    op.create_table('reconciliation_records',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('payment_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('expected_amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('actual_amount', sa.Numeric(19, 2), ),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('matched_at', sa.DateTime(timezone=True), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.CheckConstraint('expected_amount >= 0', name='ck_reconciliation_expected_nonnegative'),
    )

    op.create_table('refunds',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('payment_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('reason', sa.String(None), ),
        sa.Column('idempotency_key', sa.String(128), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), ),
        sa.CheckConstraint('amount > 0', name='ck_refunds_amount_positive'),
    )

    op.create_table('settlements',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('payment_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('provider_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('txn_type', sa.String(32), , nullable=False),
        sa.Column('amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('reference', sa.String(255), ),
        sa.Column('settled_at', sa.DateTime(timezone=True), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.CheckConstraint('amount >= 0', name='ck_settlements_amount_nonnegative'),
    )

    op.create_table('transactions',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('payment_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('txn_type', sa.String(32), , nullable=False),
        sa.Column('txn_status', sa.String(32), , nullable=False),
        sa.Column('amount', sa.Numeric(19, 2), , nullable=False),
        sa.Column('currency', sa.CHAR(3), , nullable=False),
        sa.Column('provider_transaction_id', sa.String(255), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.CheckConstraint('amount >= 0', name='ck_transactions_amount_nonnegative'),
    )

    op.create_table('refund_attempts',
        sa.Column('id', postgresql.UUID(as_uuid=True), , nullable=False, primary_key=True),
        sa.Column('tenant_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('refund_id', postgresql.UUID(as_uuid=True), , nullable=False),
        sa.Column('attempt_number', sa.Integer(), , nullable=False),
        sa.Column('provider_account_id', postgresql.UUID(as_uuid=True), ),
        sa.Column('provider_refund_id', sa.String(255), ),
        sa.Column('status', sa.String(32), , nullable=False),
        sa.Column('request_json', postgresql.JSONB(), ),
        sa.Column('response_json', postgresql.JSONB(), ),
        sa.Column('created_at', sa.DateTime(timezone=True), , server_default=sa.text('CURRENT_TIMESTAMP'), nullable=False),
        sa.CheckConstraint('attempt_number >= 0', name='ck_refund_attempts_number_nonnegative'),
    )

    op.create_foreign_key(None, 'api_credentials', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'api_keys', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'applications', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'audit_events', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'customers', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'idempotency_records', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'provider_accounts', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'provider_accounts', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'users', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'webhook_events', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'webhook_events', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'oauth_clients', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'oauth_clients', 'applications', ['application_id'], ['id'])

    op.create_foreign_key(None, 'orders', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'orders', 'customers', ['customer_id'], ['id'])

    op.create_foreign_key(None, 'orders', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'payment_methods', 'customers', ['customer_id'], ['id'])

    op.create_foreign_key(None, 'payment_methods', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'payments', 'customers', ['customer_id'], ['id'])

    op.create_foreign_key(None, 'payments', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'payments', 'orders', ['order_id'], ['id'])

    op.create_foreign_key(None, 'payments', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'payments', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'payment_attempts', 'payments', ['payment_id'], ['id'])

    op.create_foreign_key(None, 'payment_attempts', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'reconciliation_records', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'reconciliation_records', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'reconciliation_records', 'payments', ['payment_id'], ['id'])

    op.create_foreign_key(None, 'reconciliation_records', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'refunds', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'refunds', 'payments', ['payment_id'], ['id'])

    op.create_foreign_key(None, 'refunds', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'settlements', 'providers', ['provider_id'], ['id'])

    op.create_foreign_key(None, 'settlements', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'settlements', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'settlements', 'payments', ['payment_id'], ['id'])

    op.create_foreign_key(None, 'transactions', 'currencies', ['currency'], ['code'])

    op.create_foreign_key(None, 'transactions', 'payments', ['payment_id'], ['id'])

    op.create_foreign_key(None, 'transactions', 'tenants', ['tenant_id'], ['id'])

    op.create_foreign_key(None, 'refund_attempts', 'refunds', ['refund_id'], ['id'])

    op.create_foreign_key(None, 'refund_attempts', 'tenants', ['tenant_id'], ['id'])

    op.create_index('ix_tenants_code', 'tenants', ['code'], unique=True)

    op.create_index('ix_api_credentials_provider_id', 'api_credentials', ['provider_id'])

    op.create_index('ix_api_keys_tenant_id', 'api_keys', ['tenant_id'])

    op.create_index('ix_applications_tenant_id', 'applications', ['tenant_id'])

    op.create_index('ix_audit_events_tenant_id', 'audit_events', ['tenant_id'])

    op.create_index('ix_audit_events_tenant_entity', 'audit_events', ['tenant_id', 'entity_type', 'entity_id'])

    op.create_index('ix_audit_events_tenant_occurred', 'audit_events', ['tenant_id', 'occurred_at'])

    op.create_index('ix_customers_tenant_id', 'customers', ['tenant_id'])

    op.create_index('ix_idempotency_records_tenant_id', 'idempotency_records', ['tenant_id'])

    op.create_index('ix_idempotency_tenant_state', 'idempotency_records', ['tenant_id', 'state'])

    op.create_index('ix_provider_accounts_tenant_id', 'provider_accounts', ['tenant_id'])

    op.create_index('ix_provider_accounts_tenant_provider', 'provider_accounts', ['tenant_id', 'provider_id'])

    op.create_index('ix_provider_accounts_provider_id', 'provider_accounts', ['provider_id'])

    op.create_index('ix_users_tenant_id', 'users', ['tenant_id'])

    op.create_index('ix_webhook_events_tenant_created', 'webhook_events', ['tenant_id', 'created_at'])

    op.create_index('ix_webhook_events_tenant_id', 'webhook_events', ['tenant_id'])

    op.create_index('ix_webhook_events_tenant_status', 'webhook_events', ['tenant_id', 'status'])

    op.create_index('ix_oauth_clients_tenant_id', 'oauth_clients', ['tenant_id'])

    op.create_index('ix_oauth_clients_application_id', 'oauth_clients', ['application_id'])

    op.create_index('ix_orders_tenant_status', 'orders', ['tenant_id', 'status'])

    op.create_index('ix_orders_tenant_id', 'orders', ['tenant_id'])

    op.create_index('ix_orders_customer_id', 'orders', ['customer_id'])

    op.create_index('ix_payment_methods_customer_id', 'payment_methods', ['customer_id'])

    op.create_index('ix_payment_methods_tenant_customer', 'payment_methods', ['tenant_id', 'customer_id'])

    op.create_index('ix_payment_methods_tenant_id', 'payment_methods', ['tenant_id'])

    op.create_index('uq_payments_tenant_idem', 'payments', ['tenant_id', 'idempotency_key'], unique=True, postgresql_where=sa.text('idempotency_key IS NOT NULL'))

    op.create_index('ix_payments_provider_id', 'payments', ['provider_id'])

    op.create_index('ix_payments_provider_payment_id', 'payments', ['provider_payment_id'])

    op.create_index('ix_payments_tenant_created', 'payments', ['tenant_id', 'created_at'])

    op.create_index('ix_payments_order_id', 'payments', ['order_id'])

    op.create_index('ix_payments_customer_id', 'payments', ['customer_id'])

    op.create_index('ix_payments_tenant_status', 'payments', ['tenant_id', 'status'])

    op.create_index('ix_payments_tenant_idem', 'payments', ['tenant_id', 'idempotency_key'])

    op.create_index('ix_payments_tenant_id', 'payments', ['tenant_id'])

    op.create_index('ix_payment_attempts_payment_id', 'payment_attempts', ['payment_id'])

    op.create_index('ix_payment_attempts_tenant_id', 'payment_attempts', ['tenant_id'])

    op.create_index('ix_reconciliation_tenant_created', 'reconciliation_records', ['tenant_id', 'created_at'])

    op.create_index('ix_reconciliation_tenant_status', 'reconciliation_records', ['tenant_id', 'status'])

    op.create_index('ix_reconciliation_records_payment_id', 'reconciliation_records', ['payment_id'])

    op.create_index('ix_reconciliation_records_tenant_id', 'reconciliation_records', ['tenant_id'])

    op.create_index('uq_refunds_tenant_idem', 'refunds', ['tenant_id', 'idempotency_key'], unique=True, postgresql_where=sa.text('idempotency_key IS NOT NULL'))

    op.create_index('ix_refunds_tenant_id', 'refunds', ['tenant_id'])

    op.create_index('ix_refunds_tenant_status', 'refunds', ['tenant_id', 'status'])

    op.create_index('ix_refunds_payment_id', 'refunds', ['payment_id'])

    op.create_index('ix_settlements_tenant_id', 'settlements', ['tenant_id'])

    op.create_index('ix_settlements_tenant_created', 'settlements', ['tenant_id', 'created_at'])

    op.create_index('ix_settlements_tenant_status', 'settlements', ['tenant_id', 'status'])

    op.create_index('ix_settlements_payment_id', 'settlements', ['payment_id'])

    op.create_index('ix_transactions_tenant_created', 'transactions', ['tenant_id', 'created_at'])

    op.create_index('ix_transactions_payment_id', 'transactions', ['payment_id'])

    op.create_index('ix_transactions_provider_transaction_id', 'transactions', ['provider_transaction_id'])

    op.create_index('ix_transactions_tenant_id', 'transactions', ['tenant_id'])

    op.create_index('ix_refund_attempts_refund_id', 'refund_attempts', ['refund_id'])

    op.create_index('ix_refund_attempts_tenant_id', 'refund_attempts', ['tenant_id'])


def downgrade() -> None:

    op.drop_table('refund_attempts')
    op.drop_table('transactions')
    op.drop_table('settlements')
    op.drop_table('refunds')
    op.drop_table('reconciliation_records')
    op.drop_table('payment_attempts')
    op.drop_table('payments')
    op.drop_table('payment_methods')
    op.drop_table('orders')
    op.drop_table('oauth_clients')
    op.drop_table('webhook_events')
    op.drop_table('users')
    op.drop_table('provider_accounts')
    op.drop_table('idempotency_records')
    op.drop_table('customers')
    op.drop_table('audit_events')
    op.drop_table('applications')
    op.drop_table('api_keys')
    op.drop_table('api_credentials')
    op.drop_table('tenants')
    op.drop_table('providers')
    op.drop_table('currencies')