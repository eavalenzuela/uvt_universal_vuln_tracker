import json
import logging
from collections.abc import Iterable

VALID_ROLES = {"Admin", "Analyst", "Viewer"}


logger = logging.getLogger(__name__)


def _parse_pairs(raw: str) -> dict | None:
    """Parse ``group:Role,group2:Role`` — the format .env.example used to show.

    The JSON-only parser silently returned {} for it, so every SSO user fell
    back to the default role with nothing logged.
    """
    mapping = {}
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        group, sep, role = chunk.rpartition(":")
        if not sep or not group.strip():
            return None
        mapping[group.strip()] = role.strip()
    return mapping


def _load_mapping(config, key: str, value_label: str) -> dict:
    raw = (config.get(key, "") or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            mapping = json.loads(raw)
        except json.JSONDecodeError:
            mapping = None
    else:
        mapping = _parse_pairs(raw)
    if not isinstance(mapping, dict):
        logger.warning("%s is not valid JSON or group:%s pairs; ignoring it", key, value_label)
        return {}
    return mapping


def load_role_mapping(config):
    mapping = _load_mapping(config, "OIDC_ROLE_MAPPING", "Role")

    normalized = {}
    for group, role in mapping.items():
        if not isinstance(group, str) or not isinstance(role, str):
            continue
        clean_role = role.strip()
        if clean_role in VALID_ROLES:
            normalized[group] = clean_role
    return normalized


def claim_groups(claims: dict, config) -> list[str]:
    groups_claim = config.get("OIDC_GROUPS_CLAIM", "groups")
    groups = claims.get(groups_claim, [])
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, Iterable):
        groups = []
    return [g for g in groups if isinstance(g, str)]


def load_team_mapping(config) -> dict[str, str]:
    """OIDC_TEAM_MAPPING: IdP group -> team slug, as JSON
    (``{"payments-eng": "payments"}``) or ``group:slug`` pairs."""
    mapping = _load_mapping(config, "OIDC_TEAM_MAPPING", "team-slug")
    return {
        group: slug.strip().lower()
        for group, slug in mapping.items()
        if isinstance(group, str) and isinstance(slug, str) and slug.strip()
    }


def map_claims_to_team_slugs(claims: dict, config) -> set[str]:
    mapping = load_team_mapping(config)
    return {mapping[g] for g in claim_groups(claims, config) if g in mapping}


def map_claims_to_role(claims: dict, config) -> str:
    default_role = config.get("OIDC_DEFAULT_ROLE", "Viewer")
    if default_role not in VALID_ROLES:
        default_role = "Viewer"

    groups = claim_groups(claims, config)
    mapping = load_role_mapping(config)
    for group in groups:
        mapped = mapping.get(group)
        if mapped:
            return mapped

    return default_role
