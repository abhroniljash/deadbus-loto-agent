from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ChallengeRecord:
    token: str
    equipment_id: str
    action: str
    operator_id: str
    lock_epoch: int
    permit_id: str
    required_role: str | None
    expires_at: float


class ConfirmationAuthority:
    """Stateless HMAC-SHA256 human confirmation authority with single-use replay protection.

    Tokens encode equipment_id, action, operator_id, lock_epoch, permit_id, required_role,
    expiration timestamp, and a random nonce, signed with HMAC-SHA256. Any change to the
    equipment lock epoch or permit invalidates the token automatically. Single-use replay
    protection works via an in-memory set locally or DynamoDB conditional put on AWS.
    """

    def __init__(
        self,
        secret_key: bytes | None = None,
        ttl_seconds: int = 300,
        tokens_table: str | None = None,
        region_name: str = "us-east-1",
    ) -> None:
        env_secret = os.environ.get("DEADBUS_HMAC_SECRET")
        if secret_key is not None:
            self._secret = secret_key
        elif env_secret:
            self._secret = env_secret.encode("utf-8")
        else:
            self._secret = secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._tokens_table_name = tokens_table or os.environ.get("DEADBUS_TOKENS_TABLE")
        self._region_name = region_name
        self._ddb_table: Any | None = None
        self._lock = threading.RLock()
        self._consumed: set[str] = set()

    def _get_ddb_table(self) -> Any:
        if self._ddb_table is None and self._tokens_table_name:
            import boto3

            self._ddb_table = boto3.resource("dynamodb", region_name=self._region_name).Table(
                self._tokens_table_name
            )
        return self._ddb_table

    def issue_token(
        self,
        *,
        equipment_id: str,
        action: str,
        operator_id: str,
        lock_epoch: int,
        permit_id: str,
        required_role: str | None = None,
    ) -> ChallengeRecord:
        expires_at = int(time.time()) + self._ttl
        nonce = secrets.token_hex(6)
        claims = {
            "eq": equipment_id,
            "act": action,
            "op": operator_id,
            "ep": lock_epoch,
            "prm": permit_id,
            "role": required_role or "",
            "exp": expires_at,
            "n": nonce,
        }
        raw_claims = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64_claims = base64.urlsafe_b64encode(raw_claims).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64_claims.encode("ascii"), hashlib.sha256).hexdigest()[:24].upper()
        token = f"DB-CHK-{b64_claims}.{sig}"
        return ChallengeRecord(
            token=token,
            equipment_id=equipment_id,
            action=action,
            operator_id=operator_id,
            lock_epoch=lock_epoch,
            permit_id=permit_id,
            required_role=required_role,
            expires_at=float(expires_at),
        )

    def verify_and_consume(
        self,
        *,
        token: str,
        equipment_id: str,
        action: str,
        operator_id: str | None,
        lock_epoch: int,
        permit_id: str,
        actual_role: str | None = None,
    ) -> tuple[bool, str]:
        if not isinstance(token, str) or not token.strip().startswith("DB-CHK-"):
            return False, "Missing or malformed human confirmation token"

        body = token.strip()[len("DB-CHK-") :]
        if "." not in body:
            return False, "Malformed confirmation token structure"
        b64_claims, provided_sig = body.rsplit(".", 1)

        expected_sig = hmac.new(self._secret, b64_claims.encode("ascii"), hashlib.sha256).hexdigest()[:24].upper()
        if not hmac.compare_digest(provided_sig.upper(), expected_sig):
            return False, "Confirmation token signature verification failed"

        try:
            padded = b64_claims + "=" * (-len(b64_claims) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception:
            return False, "Confirmation token claims corrupted"

        now = time.time()
        if now > float(claims.get("exp", 0)):
            return False, "Confirmation token expired"
        if claims.get("eq") != equipment_id or claims.get("act") != action:
            return False, "Confirmation token bound to a different equipment_id or action"
        if int(claims.get("ep", -1)) != lock_epoch or claims.get("prm") != permit_id:
            return False, "Confirmation token stale: lock state or permit changed after issuance"
        if operator_id is not None and claims.get("op") != operator_id:
            return False, "Confirmation token bound to a different operator"
        req_role = claims.get("role") or None
        if req_role is not None and actual_role != req_role:
            return False, f"Confirmation requires role {req_role}"

        nonce_key = f"{claims.get('n')}:{provided_sig.upper()}"
        if not self._mark_consumed(nonce_key, int(claims["exp"])):
            return False, "Confirmation token has already been consumed (replay rejected)"
        return True, f"Confirmation token verified and consumed (signer={claims.get('op')})"

    def _mark_consumed(self, nonce_key: str, expires_at: int) -> bool:
        ddb_tbl = self._get_ddb_table()
        if ddb_tbl is not None:
            from botocore.exceptions import ClientError

            try:
                ddb_tbl.put_item(
                    Item={"token_id": nonce_key, "ttl": expires_at},
                    ConditionExpression="attribute_not_exists(token_id)",
                )
                return True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    return False
                raise
        with self._lock:
            if nonce_key in self._consumed:
                return False
            self._consumed.add(nonce_key)
            return True
