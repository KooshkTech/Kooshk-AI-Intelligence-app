from typing import Any


class SqlApprovalError(Exception):
    pass


class SqlApprovalNotFound(SqlApprovalError):
    pass


class SqlApprovalForbidden(SqlApprovalError):
    pass


class SqlApprovalInactive(SqlApprovalError):
    pass


def get_owned_pending_checkpoint(
    graph: Any,
    query_id: str,
    username: str,
) -> dict[str, dict[str, str]]:
    config = {"configurable": {"thread_id": query_id}}
    snapshot = graph.get_state(config)
    state = snapshot.values if snapshot is not None else {}
    if not state:
        raise SqlApprovalNotFound("Pending SQL approval was not found")
    if state.get("user_id") != username:
        raise SqlApprovalForbidden("Pending SQL approval belongs to another user")
    if not snapshot.next or "request_sql_approval" not in snapshot.next:
        raise SqlApprovalInactive("SQL approval is no longer pending")
    return config
