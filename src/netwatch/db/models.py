"""ORM models.

Schema design intent:

- `devices` is the slowly-changing system-of-record per MAC. Holds policy
  metadata (kind, owner, allowed_ssids), block state, and audit columns.
- `sightings` is an append-only event log — every association/disassoc
  we observe goes here. Used for "first seen", history queries, and
  forensics.
- `policies` stores SSID policy as rows so it can be edited via the UI
  and audited. SSID name is the natural key.
- `actions` is an audit log of every block/unblock/notify we issued.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DeviceKind(StrEnum):
    UNKNOWN = "unknown"
    PERSONAL = "personal"
    IOT = "iot"
    CAMERA = "camera"
    INFRASTRUCTURE = "infrastructure"  # APs, switches


class DeviceStatus(StrEnum):
    UNAPPROVED = "unapproved"  # never seen before -> probably auto-blocked
    KNOWN = "known"  # approved
    FLAGGED = "flagged"  # explicit watchlist
    BLOCKED = "blocked"  # currently blocked at UniFi


class ConnectionType(StrEnum):
    UNKNOWN = "unknown"
    WIRELESS = "wireless"
    WIRED = "wired"


class SightingEvent(StrEnum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    ROAMED = "roamed"


class ActionKind(StrEnum):
    BLOCK = "block"
    UNBLOCK = "unblock"
    APPROVE = "approve"
    NOTIFY = "notify"
    POLICY_VIOLATION = "policy_violation"


class ActionResult(StrEnum):
    OK = "ok"
    FAILED = "failed"
    SKIPPED = "skipped"


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


class Device(Base):
    __tablename__ = "devices"

    mac: Mapped[str] = mapped_column(String(17), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    oui: Mapped[str] = mapped_column(String(255), default="")
    kind: Mapped[DeviceKind] = mapped_column(String(32), default=DeviceKind.UNKNOWN, index=True)
    owner: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[DeviceStatus] = mapped_column(
        String(32), default=DeviceStatus.UNAPPROVED, index=True
    )
    controller_blocked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    denied_ssids: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    # Operator's "I recognize this" mark. Display-only: never affects policy.
    remembered: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    # JSON list of SSID strings the device is allowed on.
    allowed_ssids: Mapped[list[str]] = mapped_column(JSON, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")

    # Most-recent sighting denormalized for fast list views.
    last_ssid: Mapped[str] = mapped_column(String(64), default="")
    last_ip: Mapped[str] = mapped_column(String(45), default="")
    last_ap_mac: Mapped[str] = mapped_column(String(17), default="")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    connection_type: Mapped[ConnectionType] = mapped_column(
        String(16), default=ConnectionType.UNKNOWN, index=True
    )
    is_online: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )

    sightings: Mapped[list[Sighting]] = relationship(
        back_populates="device", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"Device(mac={self.mac!r}, status={self.status}, name={self.name!r})"


class Sighting(Base):
    __tablename__ = "sightings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str] = mapped_column(
        String(17), ForeignKey("devices.mac", ondelete="CASCADE"), index=True
    )
    event: Mapped[SightingEvent] = mapped_column(String(32), index=True)
    ssid: Mapped[str] = mapped_column(String(64), default="", index=True)
    ip: Mapped[str] = mapped_column(String(45), default="")
    ap_mac: Mapped[str] = mapped_column(String(17), default="")
    rssi: Mapped[int | None] = mapped_column(Integer)
    # Original UniFi event payload, for forensics + future re-processing.
    raw: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )

    device: Mapped[Device] = relationship(back_populates="sightings")


Index("ix_sightings_mac_observed", Sighting.mac, Sighting.observed_at)


class Policy(Base):
    __tablename__ = "policies"

    # SSID is the natural key. We use a surrogate id only because some
    # SSIDs include spaces and we want a stable URL-friendly slug too.
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ssid: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    internal_name: Mapped[str] = mapped_column(String(64), default="")
    vlan: Mapped[int | None] = mapped_column(Integer)

    # Policy semantics
    allow_kinds: Mapped[list[str]] = mapped_column(JSON, default=list)
    allow_owners: Mapped[list[str]] = mapped_column(JSON, default=list)
    auto_block_unknown: Mapped[bool] = mapped_column(Boolean, default=True)
    block_wrong_ssid: Mapped[bool] = mapped_column(Boolean, default=False)

    description: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class Action(Base):
    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), index=True)
    ssid: Mapped[str] = mapped_column(String(64), default="")
    kind: Mapped[ActionKind] = mapped_column(String(32), index=True)
    result: Mapped[ActionResult] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text, default="")
    # Free-form context: who triggered (engine vs. user), HA action id, etc.
    context: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


# ---------------------------------------------------------------------------
# Auth tables
# ---------------------------------------------------------------------------


class UserSource(StrEnum):
    """How an account was made. How someone signs in now: `password_hash` and `connections`."""

    LOCAL = "local"  # username + password row created via the UI
    OIDC = "oidc"  # auto-provisioned on first SSO login


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    email: Mapped[str] = mapped_column(String(255), default="", index=True)
    # Empty for people who only have single sign-on.
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    source: Mapped[UserSource] = mapped_column(String(16), default=UserSource.LOCAL)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_disabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    sessions: Mapped[list[Session]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )
    # Always loaded with the account, because every rule about signing in needs them.
    connections: Mapped[list[SsoConnection]] = relationship(
        lazy="selectin",
        order_by="SsoConnection.provider_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Avatar(Base):
    __tablename__ = "avatars"

    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    media_type: Mapped[str] = mapped_column(String(32))
    data: Mapped[bytes] = mapped_column(LargeBinary)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class Session(Base):
    __tablename__ = "sessions"

    # SHA-256 of the random token in the user's cookie, so the database never
    # holds anything that can be used to sign in.
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # For audit + revoke-all-other-sessions UX.
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    user: Mapped[User] = relationship(back_populates="sessions")


class Invite(Base):
    """A link that lets one person create an account. Used or expired ones are deleted."""

    __tablename__ = "invites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256 of the link's token.
    note: Mapped[str] = mapped_column(String(128), default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    # It stops working when this person is no longer an administrator.
    created_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------------------------------
# OIDC providers (configured via the Settings UI)
# ---------------------------------------------------------------------------


class OAuthProviderKind(StrEnum):
    AUTHENTIK = "authentik"
    GENERIC_OIDC = "generic_oidc"


class OAuthProvider(Base):
    __tablename__ = "oauth_providers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(128))
    kind: Mapped[OAuthProviderKind] = mapped_column(String(32), default=OAuthProviderKind.AUTHENTIK)
    client_id: Mapped[str] = mapped_column(String(255))
    client_secret: Mapped[str] = mapped_column(String(255))
    # OIDC discovery is run against `{issuer_url}/.well-known/openid-configuration`
    # so admins don't paste per-endpoint URLs.
    issuer_url: Mapped[str] = mapped_column(String(512))
    # What the service calls itself, learned when someone signs in.
    issuer: Mapped[str] = mapped_column(String(512), default="", server_default="")
    # Comma-separated scopes string for easy admin editing.
    scopes: Mapped[str] = mapped_column(String(255), default="openid,profile,email")
    auto_register: Mapped[bool] = mapped_column(Boolean, default=True)
    default_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )

    def vouches_for(self, connection: SsoConnection) -> bool:
        """Only for connections made at its current address. Ones from before issuers were
        recorded have none yet; the next sign-in fills it in.
        """
        return connection.issuer in ("", self.issuer or self.issuer_url.rstrip("/"))


class SsoConnection(Base):
    """An account and the person at a provider who may sign in to it. The issuer and subject
    identify that person, so a new name or email there changes nothing.
    """

    __tablename__ = "sso_connections"
    __table_args__ = (UniqueConstraint("provider_id", "issuer", "subject"),)

    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    provider_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("oauth_providers.id", ondelete="CASCADE"), primary_key=True
    )
    issuer: Mapped[str] = mapped_column(String(512))
    subject: Mapped[str] = mapped_column(String(255))
    # Both unknown for connections from before they were recorded.
    connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    provider: Mapped[OAuthProvider] = relationship(lazy="joined")


class OAuthState(Base):
    """Per-login-attempt state.

    Persists the CSRF state, PKCE verifier, nonce, post-login next URL, and
    which provider this attempt belongs to, so we can validate the IdP's
    callback came from a flow we actually started. Short-lived (~10 min).
    """

    __tablename__ = "oauth_states"

    state: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider_name: Mapped[str] = mapped_column(String(64), index=True)
    code_verifier: Mapped[str] = mapped_column(String(128))
    nonce: Mapped[str] = mapped_column(String(64))
    redirect_uri: Mapped[str] = mapped_column(String(512))
    next_url: Mapped[str] = mapped_column(String(512), default="/")
    # Set when a signed-in person is connecting SSO to their own account.
    link_user_id: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


class PendingLink(Base):
    """Someone a provider vouched for, whose name is taken here. They may connect to that
    account with its password. Works once, for 10 minutes.

    A new table needs no numbered upgrade step, so an older image can still open the database.
    """

    __tablename__ = "pending_links"

    # SHA-256 of the token in the browser's cookie.
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    # A hash of the stored password hash, to notice that the password changed.
    password_mark: Mapped[str] = mapped_column(String(64))
    provider_name: Mapped[str] = mapped_column(String(64))
    issuer: Mapped[str] = mapped_column(String(512))
    subject: Mapped[str] = mapped_column(String(255))
    next_url: Mapped[str] = mapped_column(String(512), default="/")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )


__table_args__ = (UniqueConstraint("ssid", name="uq_policies_ssid"),)


# ---------------------------------------------------------------------------
# App configuration (DB-backed runtime settings)
# ---------------------------------------------------------------------------


class AppConfig(Base):
    """Key-value store for runtime configuration.

    Each row is a config section (e.g. "unifi", "mqtt") with its values
    stored as a JSON blob. This replaces env-var-based config for service
    integrations so the app can be configured entirely through the web UI.
    """

    __tablename__ = "app_config"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
