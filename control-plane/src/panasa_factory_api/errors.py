"""Structured API errors (FC-1..FC-3). Bodies the existing UI can display:

- 422: ``{"detail": [{"field", "message", "code"}]}`` (``axiosErrorDetail`` renders arrays);
- 401/403/404/409/501: ``{"detail": "<fixed text or reason code>"}``;
- 500: ``{"detail": "Internal error"}``; never exception text.
Validation errors never echo the submitted input.
"""

from dataclasses import dataclass
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

NOT_AUTHENTICATED: Final = "Not authenticated"
FORBIDDEN: Final = "Forbidden"
NOT_FOUND: Final = "Not found"
NOT_IMPLEMENTED: Final = "Not implemented in this milestone"


class ApiError(Exception):
    def __init__(self, status: int, detail: Any) -> None:
        super().__init__(status)
        self.status = status
        self.detail = detail


@dataclass(frozen=True, slots=True)
class FieldError:
    field: str
    message: str
    code: str

    def as_dict(self) -> dict[str, str]:
        return {"field": self.field, "message": self.message, "code": self.code}


class ValidationFailedError(ApiError):
    def __init__(self, errors: list[FieldError]) -> None:
        super().__init__(422, [e.as_dict() for e in errors])
        self.errors = errors


def unauthorized() -> ApiError:
    return ApiError(401, NOT_AUTHENTICATED)


def forbidden() -> ApiError:
    return ApiError(403, FORBIDDEN)


def not_found() -> ApiError:
    return ApiError(404, NOT_FOUND)


def conflict(code: str) -> ApiError:
    return ApiError(409, code)


def not_implemented() -> ApiError:
    return ApiError(501, NOT_IMPLEMENTED)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def api_error(_: Request, error: ApiError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if error.status == 401 else None
        return JSONResponse({"detail": error.detail}, status_code=error.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def request_validation(_: Request, error: RequestValidationError) -> JSONResponse:
        items = []
        for e in error.errors()[:50]:
            loc = [str(p) for p in e.get("loc", ()) if p not in ("body", "query", "path")]
            items.append(
                {
                    "field": ".".join(loc) or "body",
                    "message": str(e.get("msg", "invalid value"))[:200],
                    "code": str(e.get("type", "invalid"))[:64],
                }
            )
        return JSONResponse({"detail": items}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, error: StarletteHTTPException) -> JSONResponse:
        detail = {404: NOT_FOUND, 405: "Method not allowed"}.get(error.status_code, "Error")
        return JSONResponse({"detail": detail}, status_code=error.status_code)

    @app.exception_handler(Exception)
    async def internal(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Internal error"}, status_code=500)
