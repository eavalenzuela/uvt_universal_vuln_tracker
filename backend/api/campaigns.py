"""Team remediation campaigns. Progress always follows current finding status."""

from datetime import UTC, date, datetime

from flask import Blueprint, jsonify, request
from sqlalchemy import and_, case, func

from ..auth import login_required, role_required
from ..database import db
from ..models import Finding, User, UserTeam
from ..models.findings import OPEN_FINDING_STATUSES, Campaign, CampaignFinding
from ..services.audit import record_audit
from ..services.team_scope import team_scope
from .validation import ValidationError, error_response

bp = Blueprint("campaigns_api", __name__, url_prefix="/api/findings/campaigns")


def _summary(campaign_id=None):
    query = team_scope(Campaign.query, Campaign, request.user)
    if campaign_id is not None:
        query = query.filter(Campaign.id == campaign_id)
    done = case((Finding.status.notin_(OPEN_FINDING_STATUSES), 1), else_=0)
    rows = (
        query.outerjoin(User, User.id == Campaign.owner_id)
        .outerjoin(CampaignFinding, CampaignFinding.campaign_id == Campaign.id)
        .outerjoin(Finding, and_(Finding.id == CampaignFinding.finding_id, Finding.team_id == Campaign.team_id))
        .with_entities(Campaign, User.username, func.count(Finding.id), func.sum(done))
        .group_by(Campaign.id, User.username)
        .order_by(Campaign.deadline, Campaign.id)
    )
    today = datetime.now(UTC).date()
    return [
        {
            "id": c.id,
            "name": c.name,
            "team_id": c.team_id,
            "owner_id": c.owner_id,
            "owner": owner,
            "deadline": c.deadline.isoformat(),
            "total": total,
            "completed": completed,
            "overdue": c.deadline < today and completed < total,
        }
        for c, owner, total, completed in rows
    ]


@bp.get("")
@login_required
def campaigns():
    """List remediation campaigns with current completion counts.
    ---
    get:
      summary: List remediation campaigns
      responses:
        200:
          description: Campaigns in deadline order
    """
    return jsonify(items=_summary())


@bp.post("")
@role_required("Admin", "Analyst")
def create_campaign():
    """Create a team campaign from selected findings.
    ---
    post:
      summary: Create a remediation campaign
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name, deadline, owner_id, finding_ids]
              properties:
                name: {type: string, maxLength: 160}
                deadline: {type: string, format: date}
                owner_id: {type: integer}
                finding_ids: {type: array, items: {type: integer}, minItems: 1, maxItems: 500}
      responses:
        201:
          description: Created
    """
    return _save()


@bp.patch("/<int:campaign_id>")
@role_required("Admin", "Analyst")
def edit_campaign(campaign_id):
    """Update campaign details or add selected findings.
    ---
    patch:
      summary: Update a remediation campaign
      responses:
        200:
          description: Updated
    """
    return _save(campaign_id)


def _save(campaign_id=None):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data or set(data) - {"name", "owner_id", "deadline", "finding_ids"}:
        raise ValidationError("Provide campaign fields")
    ids = data.get("finding_ids", [])
    if (
        not isinstance(ids, list)
        or len(ids) > 500
        or any(type(fid) is not int or fid < 1 for fid in ids)
        or (not ids and not campaign_id)
    ):
        raise ValidationError("Select 1–500 findings", field="finding_ids")
    if campaign_id is not None:
        campaign = (
            team_scope(Campaign.query, Campaign, request.user)
            .filter_by(id=campaign_id)
            .with_for_update()
            .first_or_404()
        )
    else:
        campaign = Campaign()
    if ids:
        rows = (
            team_scope(Finding.query, Finding, request.user)
            .filter(Finding.id.in_(ids))
            .with_entities(Finding.id, Finding.team_id)
            .order_by(Finding.id)
            .with_for_update()
            .all()
        )
        if len(rows) != len(set(ids)):
            return error_response("Finding not found", status_code=404)
        teams = {row.team_id for row in rows}
        if len(teams) != 1 or (campaign_id and campaign.team_id not in teams):
            raise ValidationError("Choose findings from a single campaign team", field="finding_ids")
        campaign.team_id = teams.pop()
    name = data.get("name", campaign.name)
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 160:
        raise ValidationError("Provide a campaign name up to 160 characters", field="name")
    if "deadline" in data or not campaign_id:
        try:
            campaign.deadline = date.fromisoformat(data.get("deadline"))
        except (ValueError, TypeError):
            raise ValidationError("Provide a deadline date", field="deadline") from None
    owner_id = data.get("owner_id", campaign.owner_id)
    owner = db.session.get(User, owner_id) if type(owner_id) is int else None
    if (
        not owner
        or not owner.is_active
        or (owner.role != "Admin" and not UserTeam.query.filter_by(user_id=owner_id, team_id=campaign.team_id).first())
    ):
        raise ValidationError("Choose an active member of this team or an Admin", field="owner_id")
    campaign.name = name.strip()
    campaign.owner_id = owner.id
    db.session.add(campaign)
    db.session.flush()
    current = {
        row.finding_id
        for row in CampaignFinding.query.filter_by(campaign_id=campaign.id).filter(CampaignFinding.finding_id.in_(ids))
    }
    added = sorted(set(ids) - current)
    db.session.add_all([CampaignFinding(campaign_id=campaign.id, finding_id=fid) for fid in added])
    record_audit(
        "campaign.update" if campaign_id else "campaign.create",
        "campaigns",
        campaign.id,
        team_id=campaign.team_id,
        new_values={
            "name": campaign.name,
            "deadline": campaign.deadline,
            "owner_id": owner.id,
            "added": added,
            "added_count": len(added),
        },
    )
    db.session.commit()
    return jsonify(_summary(campaign.id)[0]), 200 if campaign_id else 201
