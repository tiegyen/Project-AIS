"""Backend service modules separated by member task to prevent merge conflicts.

Rule: Always import directly from the target service module (for example:
`from backend.services.auth_service import AuthService`). Do not aggregate all
services into this `__init__.py` file.
"""
