"""The errors a call raises. All of them are a DocDBError."""


class DocDBError(Exception):
    """A call failed."""

    default = "docdb error"

    def __init__(self, message: str = "") -> None:
        super().__init__(message or self.default)


class NotFoundError(DocDBError):
    default = "no such document"


class ExistsError(DocDBError):
    """The _id, or a unique value, is already there."""

    default = "already there"


class InvalidError(DocDBError):
    """The request or a value is not acceptable."""

    default = "invalid request"


class UnauthorizedError(DocDBError):
    default = "wrong user or password"


class ForbiddenError(DocDBError):
    """The user's role does not allow it."""

    default = "not allowed"


class TooManyError(DocDBError):
    """Too many sign-ins failed: wait a little."""

    default = "too many failed sign-ins"


class ServerError(DocDBError):
    default = "server error"


class CertificateError(DocDBError):
    """The server's certificate is not trusted: trying again will not help."""

    default = "the server's certificate is not trusted"


class UnavailableError(DocDBError):
    """The server could not be reached or could not take the request; nothing
    was changed. Try again after a pause."""

    default = "no server available"


class UnknownResultError(DocDBError):
    """A write may or may not have happened: read before writing again."""

    default = "the write may or may not have happened"
