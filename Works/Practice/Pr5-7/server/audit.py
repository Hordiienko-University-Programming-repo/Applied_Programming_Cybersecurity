import time
import logging

from server.logger_setup import get_logger

logger = get_logger()


async def audit_request(request, call_next):
    start = time.perf_counter()
    status = 500

    try:
        response = await call_next(request)
        status = response.status_code
        return response

    finally:
        route = request.scope.get("route")
        path = getattr(route, "path", "<unmatched>")

        if status == 429:
            event = "rate.limit"

        elif path == "/auth/login" and status == 200:
            event = "auth.ok"

        elif path == "/auth/login" and status == 401:
            event = "auth.fail"

        elif status == 401:
            event = "auth.token_rejected"

        elif status == 403:
            event = "access.denied"

        elif status == 422:
            event = "input.invalid"

        elif status >= 400:
            event = "request.error"

        else:
            event = "request.ok"

        logger.log(
            logging.WARNING if status >= 400 else logging.INFO,
            event,
            extra={"extra": {
                "ip": request.client.host if request.client else None,
                "user": getattr(request.state, "username", None),
                "method": request.method,
                "path": path,
                "status": status,
                "duration_ms": round(
                    (time.perf_counter() - start) * 1000, 3
                )
            }}
        )
