#!/usr/bin/env python
"""Django's command-line utility for administrative tasks (Task 09)."""

import os
import sys
from pathlib import Path


def main() -> None:
    # Ensure the repo root is importable (so `import django_gateway` works)
    # regardless of which directory manage.py is invoked from.
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Is it installed and available on PYTHONPATH?"
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
