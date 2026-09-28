"""Unit tests for the Security abstractions (Task 08).

Covers the Task 08 deliverables:
- encryption round-trip plus a key-rotation scenario,
- HMAC sign/verify including tampered-payload rejection and a constant-time
  (``compare_digest``) sanity check,
- secrets provider behaviour incl. dev/local-only marking and redaction,
- credential store include-encryption-at-rest behaviour.

All cryptographic keys and secrets in fixtures are obviously fake.
"""
