"""Most tests exercise behaviour, not sign-in. tests/test_role_login.py turns the login back on."""
import os

os.environ.setdefault("INSIEDR_DASHBOARD_AUTH_ENFORCED", "false")
