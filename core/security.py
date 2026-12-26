from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from typing_extensions import Annotated
from typing import Any

import access_control
from core.database import get_conn, get_timescaledb_conn
from core.jwt_auth import TokenError, verify_authorization_header

UNAUTHORIZED_MESSAGE = "You are not authorized (no token or invalid token is present)."


def get_username_from_request(request: Request):
    if "jwt" in request.query_params:
        return None
    authorization = request.headers.get("Authorization")
    if authorization:
        try:
            result = verify_authorization_header(authorization)
        except TokenError:
            return None
        return result.get("email")
    consumer_username = request.headers.get("X-Consumer-Username")
    if consumer_username and consumer_username != "anonymous":
        return consumer_username
    return None


def get_acl_user(request: Request, conn: Any = Depends(get_conn)) -> access_control.ACL:
    username = get_username_from_request(request)
    if not username:
        raise HTTPException(status_code=401, detail=UNAUTHORIZED_MESSAGE)

    acl = access_control.AccessControl().retrieve_acl_user(username, conn)
    if not acl:
        raise HTTPException(status_code=401, detail=UNAUTHORIZED_MESSAGE)
    return acl


def not_authorized(error_msg):
    return JSONResponse(status_code=403, content={"error": error_msg})


DbConn = Annotated[Any, Depends(get_conn)]
TimeScaleConn = Annotated[Any, Depends(get_timescaledb_conn)]
AclUser = Annotated[access_control.ACL, Depends(get_acl_user)]
