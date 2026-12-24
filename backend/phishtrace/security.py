"""Request guards: Origin validation, body size limit and response security headers."""

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class RequestGuard:
    """Pure ASGI middleware.

    CORS only hides responses; it does not stop a cross-site page from sending a request.
    So every state-changing request must carry the frontend's exact Origin.
    """

    def __init__(self, app: ASGIApp, allowed_origin: str, max_body: int) -> None:
        self.app = app
        self.allowed_origin = allowed_origin
        self.max_body = max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_secured(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _HEADERS.items():
                    headers[name] = value
            await send(message)

        async def reject(status: int, detail: str) -> None:
            await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send_secured)

        if scope["method"] in _SAFE_METHODS:
            await self.app(scope, receive, send_secured)
            return

        request_headers = Headers(scope=scope)
        if request_headers.get("origin") != self.allowed_origin:
            await reject(403, f"Changes are only accepted from {self.allowed_origin}.")
            return
        declared = request_headers.get("content-length", "")
        if declared.isdigit() and int(declared) > self.max_body:
            await reject(413, "The upload is larger than the 25 MB limit.")
            return

        # Buffer with a hard cap, so a missing or false Content-Length cannot exhaust memory.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return
            body += message.get("body", b"")
            if len(body) > self.max_body:
                await reject(413, "The upload is larger than the 25 MB limit.")
                return
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send_secured)
