from flask import abort, g, session

from database import get_db
from repositories import get_membership, list_organizations_for_user


ROLE_PERMISSIONS = {
    "owner": frozenset({"read", "write", "manage_members", "manage_workspace"}),
    "admin": frozenset({"read", "write", "manage_members", "manage_workspace"}),
    "member": frozenset({"read", "write"}),
    "viewer": frozenset({"read"}),
}
GRANTABLE_ROLES = {
    "owner": frozenset({"admin", "member", "viewer"}),
    "admin": frozenset({"member", "viewer"}),
}


def get_active_membership():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    db = get_db()
    memberships = list_organizations_for_user(db, user_id)
    if not memberships:
        session.pop("active_organization_id", None)
        return None

    active_id = session.get("active_organization_id")
    try:
        active_id = int(active_id)
    except (TypeError, ValueError):
        active_id = None
    membership = next(
        (row for row in memberships if row["organization_id"] == active_id),
        memberships[0],
    )
    session["active_organization_id"] = membership["organization_id"]
    return membership


def require_login(permission="read"):
    if "user_id" not in session:
        abort(401)
    membership = get_active_membership()
    if membership is None:
        abort(403)
    if permission not in ROLE_PERMISSIONS[membership["role"]]:
        abort(403)
    g.active_membership = membership
    return membership


def require_organization_permission(organization_id, permission):
    if "user_id" not in session:
        abort(401)
    membership = get_membership(get_db(), session["user_id"], organization_id)
    if membership is None:
        abort(404)
    if permission not in ROLE_PERMISSIONS[membership["role"]]:
        abort(403)
    return membership
