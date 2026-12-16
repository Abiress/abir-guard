"""Corporate Admin SSO (OIDC / SAML Assertion Hook), Multi-Tenant RBAC, and Tenant Quotas."""

from __future__ import annotations

import hashlib
import math
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from .mcp_http import OAuth21TokenValidator, RateLimiter
from .rbac import Permission, Principal, RbacManager, Role


class AdminAccessDenied(PermissionError):
    """Raised when an SSO identity lacks tenant isolation, RBAC permission, or quota."""


@dataclass(frozen=True)
class AdminContext:
    tenant_id: str
    subject: str
    role: Role
    auth_method: str


class AdminSsoGuard:
    """Enforce OIDC JWT or SAML assertion auth, tenant isolation, RBAC, and per-tenant limits."""

    def __init__(
        self,
        *,
        oidc_validator: Optional[OAuth21TokenValidator] = None,
        saml_verifier: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        per_tenant_rpm: int = 120,
    ) -> None:
        if oidc_validator is None and saml_verifier is None:
            raise ValueError("Configure oidc_validator and/or saml_verifier for AdminSsoGuard")
        self.oidc_validator = oidc_validator
        self.saml_verifier = saml_verifier
        self.rbac = RbacManager()
        self.per_tenant_rpm = per_tenant_rpm
        self._tenant_limiters: Dict[str, RateLimiter] = {}
        self._assigned_roles: Dict[tuple[str, str], Role] = {}
        self._lock = threading.RLock()

    def assign_role(self, tenant_id: str, subject: str, role: Role) -> None:
        """Bind an RBAC Role to a subject in `tenant_id` without altering other users."""
        if not tenant_id or not subject:
            raise ValueError("tenant_id and subject must be non-empty")
        with self._lock:
            scoped_role_name = (
                f"{role.name}@{hashlib.sha256(subject.encode('utf-8')).hexdigest()[:12]}"
            )
            scoped_role = Role(name=scoped_role_name, permissions=set(role.permissions))
            self.rbac.create_role(tenant_id, scoped_role)
            principal = Principal(
                user_id=subject, organization_id=tenant_id, workspace_id=tenant_id
            )
            prev_scoped = self._assigned_roles.get((tenant_id, subject))
            if prev_scoped is not None:
                prev_internal = (
                    f"{prev_scoped.name}@{hashlib.sha256(subject.encode('utf-8')).hexdigest()[:12]}"
                )
                self.rbac.unbind_role(principal, prev_internal)
            self.rbac.bind_role(principal, scoped_role_name)
            self._assigned_roles[(tenant_id, subject)] = Role(
                name=role.name, permissions=set(role.permissions)
            )

    def _limiter_for(self, tenant_id: str) -> RateLimiter:
        with self._lock:
            lim = self._tenant_limiters.get(tenant_id)
            if lim is None:
                lim = RateLimiter(max_requests=self.per_tenant_rpm, window=60)
                self._tenant_limiters[tenant_id] = lim
            return lim

    def authenticate_oidc(self, token: str) -> Dict[str, Any]:
        if self.oidc_validator is None:
            raise AdminAccessDenied("OIDC validator not configured")
        claims = self.oidc_validator.validate(token)
        if claims is None:
            raise AdminAccessDenied("Invalid or expired OIDC token")
        return claims

    def authenticate_saml(self, assertion_b64: str) -> Dict[str, Any]:
        if self.saml_verifier is None:
            raise AdminAccessDenied("SAML verifier not configured")
        try:
            claims = self.saml_verifier(assertion_b64)
        except AdminAccessDenied:
            raise
        except Exception as exc:
            raise AdminAccessDenied("Invalid SAML assertion") from exc
        if (
            not isinstance(claims, dict)
            or not isinstance(claims.get("sub"), str)
            or not claims.get("sub")
            or not isinstance(claims.get("tenant_id"), str)
            or not claims.get("tenant_id")
        ):
            raise AdminAccessDenied("Invalid SAML assertion")
        return claims

    def authorize_action(
        self,
        *,
        claims: Dict[str, Any],
        target_tenant_id: str,
        permission: Permission,
        auth_method: str = "oidc",
    ) -> AdminContext:
        raw_tenant = claims.get("tenant_id")
        raw_subject = claims.get("sub")
        if not isinstance(raw_tenant, str) or not raw_tenant:
            raise AdminAccessDenied("Missing or invalid tenant_id claim")
        if not isinstance(raw_subject, str) or not raw_subject:
            raise AdminAccessDenied("Missing or invalid sub claim")
        now_ts = time.time()
        if "exp" in claims:
            exp = claims["exp"]
            if (
                isinstance(exp, bool)
                or not isinstance(exp, (int, float))
                or not math.isfinite(exp)
                or exp < now_ts - 30
            ):
                raise AdminAccessDenied("Expired or invalid admin claims")
        if "nbf" in claims:
            nbf = claims["nbf"]
            if (
                isinstance(nbf, bool)
                or not isinstance(nbf, (int, float))
                or not math.isfinite(nbf)
                or nbf > now_ts + 30
            ):
                raise AdminAccessDenied("Admin claims not yet valid")
        token_tenant = raw_tenant
        subject = raw_subject
        if token_tenant != target_tenant_id:
            raise AdminAccessDenied(
                f"Cross-tenant admin access blocked: token tenant={token_tenant!r}, "
                f"target={target_tenant_id!r}"
            )
        with self._lock:
            role = self._assigned_roles.get((token_tenant, subject))
        if role is None:
            raise AdminAccessDenied(f"No RBAC role assigned for {subject!r} in {token_tenant!r}")

        principal = Principal(
            user_id=subject, organization_id=token_tenant, workspace_id=target_tenant_id
        )
        if not self.rbac.is_allowed(principal, permission):
            raise AdminAccessDenied(
                f"RBAC permission {permission.value} denied for role {role.name}"
            )

        bucket = "tenant:" + hashlib.sha256(token_tenant.encode("utf-8")).hexdigest()[:16]
        allowed, _ = self._limiter_for(token_tenant).is_allowed(bucket)
        if not allowed:
            raise AdminAccessDenied(f"Tenant rate limit exceeded for {token_tenant}")

        return AdminContext(
            tenant_id=token_tenant,
            subject=subject,
            role=role,
            auth_method=auth_method,
        )
