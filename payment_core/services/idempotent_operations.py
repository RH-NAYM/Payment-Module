"""Idempotent operation types — enumerates the six operations that must be
covered by idempotency keys (Section 11)."""

from enum import Enum


class IdempotentOperation(str, Enum):
    """The six operations that must be idempotent-key-protected."""

    CREATE_PAYMENT = "create_payment"
    INITIATE_CHECKOUT = "initiate_checkout"
    CAPTURE = "capture"
    REFUND = "refund"
    CANCEL = "cancel"
    WEBHOOK_PROCESSING = "webhook_processing"
