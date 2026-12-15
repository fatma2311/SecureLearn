"""Identity constraint names and user-facing conflict details."""

USERNAME_IDENTITY_CONSTRAINT = "accounts_user_username_ci_uniq"
EMAIL_IDENTITY_CONSTRAINT = "accounts_user_email_ci_uniq"
NATIONAL_ID_CONSTRAINT = "accounts_user_national_id_uniq"

_USERNAME_CONFLICT = ("username", "This username is already taken.")
_CONFLICTS = {
    "accounts_user_username_key": _USERNAME_CONFLICT,
    USERNAME_IDENTITY_CONSTRAINT: _USERNAME_CONFLICT,
    EMAIL_IDENTITY_CONSTRAINT: ("email", "An account with this e-mail already exists."),
    NATIONAL_ID_CONSTRAINT: ("national_id", "Registration could not be completed with the supplied ID."),
}


def identity_conflict(error):
    """Return the field and safe message for a known PostgreSQL unique violation."""
    cause = error.__cause__
    if getattr(cause, "sqlstate", None) == "23505":
        return _CONFLICTS.get(cause.diag.constraint_name)
    return None
