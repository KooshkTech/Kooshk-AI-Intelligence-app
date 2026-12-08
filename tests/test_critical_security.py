import os

os.environ.setdefault("JWT_SECRET", "test-secret-that-is-at-least-thirty-two-characters")
os.environ.setdefault("OPENAI_API_KEY", "test-only-api-key")

import jwt
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

from app.config import Settings
from app.middleware import auth
from app.middleware.auth import User
from app.security.sql_approval import (
    SqlApprovalForbidden,
    SqlApprovalInactive,
    SqlApprovalNotFound,
    get_owned_pending_checkpoint,
)
from app.services.sql_service import is_select_only


def test_jwt_secret_rejects_missing_and_placeholder_values():
    for secret in ("", "short", "change-me-to-a-long-random-string"):
        try:
            Settings(_env_file=None, jwt_secret=secret)
        except ValidationError:
            pass
        else:
            raise AssertionError(f"Accepted insecure JWT secret: {secret!r}")


def test_sql_database_url_must_be_separate_from_application_database():
    database_url = "postgresql://app:secret@db/adv_rag"
    try:
        Settings(
            _env_file=None,
            jwt_secret="test-secret-that-is-at-least-thirty-two-characters",
            database_url=database_url,
            sql_database_url=database_url,
        )
    except ValidationError:
        pass
    else:
        raise AssertionError("Accepted the primary database URL for SQL execution")


def test_admin_role_comes_from_database_not_token(monkeypatch):
    token = jwt.encode(
        {
            "sub": "operator",
            "is_admin": True,
        },
        auth.settings.jwt_secret,
        algorithm="HS256",
    )
    monkeypatch.setattr(
        auth,
        "_load_user",
        lambda username: User(username=username, is_admin=False),
    )

    user = auth.get_current_user(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token))

    assert user.username == "operator"
    assert user.is_admin is False


def test_sql_allowlist_rejects_identity_and_unapproved_tables():
    assert is_select_only("SELECT name FROM clusters")
    assert is_select_only(
        "SELECT clusters.name FROM clusters JOIN incidents "
        "ON incidents.cluster_id = clusters.cluster_id"
    )
    assert not is_select_only("SELECT password_hash FROM users")
    assert not is_select_only("SELECT * FROM information_schema.tables")
    assert not is_select_only("SELECT pg_read_file('/etc/passwd') FROM clusters")
    assert not is_select_only("SELECT * FROM clusters; DELETE FROM clusters")
    assert not is_select_only("SELECT * FROM clusters, users")
    assert not is_select_only('SELECT * FROM "users"')
    assert not is_select_only("SELECT dblink_connect('dbname=other') FROM clusters")


class Snapshot:
    def __init__(self, values, next_node=()):
        self.values = values
        self.next = next_node


class Graph:
    def __init__(self, snapshot):
        self.snapshot = snapshot

    def get_state(self, config):
        assert config["configurable"]["thread_id"] == "query-1"
        return self.snapshot


def test_sql_checkpoint_must_belong_to_authenticated_user():
    graph = Graph(
        Snapshot(
            {"user_id": "owner"},
            next_node=("request_sql_approval",),
        )
    )

    try:
        get_owned_pending_checkpoint(graph, "query-1", "other-user")
    except SqlApprovalForbidden:
        pass
    else:
        raise AssertionError("Allowed another user to resume an SQL checkpoint")


def test_sql_checkpoint_must_exist_and_still_be_pending():
    for snapshot, error in (
        (Snapshot({}), SqlApprovalNotFound),
        (Snapshot({"user_id": "owner"}, next_node=()), SqlApprovalInactive),
    ):
        graph = Graph(snapshot)
        try:
            get_owned_pending_checkpoint(graph, "query-1", "owner")
        except error:
            pass
        else:
            raise AssertionError("Accepted a nonexistent or completed SQL approval")
