"""Make the repository root importable for tests.

pytest's prepend import mode inserts the directory of the nearest conftest.py
into ``sys.path``. Without this file, running the bare ``pytest`` executable
(no ``-m``, so no implicit cwd entry) cannot import the ``scripts`` package
used by tests/test_a11y.py and tests/test_performance.py, while
``python -m pytest`` can. Keeping both invocations equivalent matters because
``codeproof scan`` runs the ``pytest`` executable.
"""
