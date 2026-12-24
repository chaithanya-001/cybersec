from typing import Annotated, Literal
from datetime import date, datetime
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Text = Annotated[str, StringConstraints(strip_whitespace=True,min_length=1,max_length=120)]
Long = Annotated[str, StringConstraints(strip_whitespace=True,min_length=1,max_length=2000)]
OptionalText = Annotated[str, StringConstraints(strip_whitespace=True,max_length=2000)]
Email = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True,min_length=3,max_length=254,pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")]
Role = Literal["admin","analyst","viewer"]
Severity = Literal["critical","high","medium","low"]
Source = Literal["simulated","imported"]

class Model(BaseModel):
    model_config=ConfigDict(extra="forbid")

class Login(Model):
    email: Email
    password: Annotated[str, Field(min_length=1,max_length=256)]

class UserCreate(Model):
    email: Email
    display_name: Text
    role: Role
    password: Annotated[str,Field(min_length=12,max_length=256)]

class UserChange(Model):
    role: Role
    active: bool

class PasswordChange(Model):
    old_password: Annotated[str,Field(min_length=1,max_length=256)]
    new_password: Annotated[str,Field(min_length=12,max_length=256)]

class Identity(Model):
    name: Text
    email: Email
    department: Text
    account_type: Literal["employee","guest","service"]
    privileged: bool
    mfa: bool
    legacy_auth: bool
    active: bool = True
    source: Source = "simulated"

class Asset(Model):
    name: Text
    kind: Text
    owner: Text
    criticality: Annotated[int,Field(ge=1,le=5)]
    managed: bool
    encrypted: bool
    patched: bool
    compliant: bool
    segment: Text
    internet_exposed: bool
    source: Source = "simulated"

class Policy(Model):
    name: Text
    scope: Literal["all","privileged","guests","employees"]
    enabled: bool
    mfa_required: bool
    compliant_device: bool
    block_legacy: bool
    session_reauth: bool
    exclude_privileged: bool
    source: Source = "simulated"

class CloudConfig(Model):
    name: Text
    service: Literal["Azure Storage","Azure Key Vault","Azure SQL","Entra ID","Azure VM","Other"]
    public_access: bool
    encryption: bool
    logging: bool
    least_privilege: bool
    source: Source = "simulated"

class Segment(Model):
    name: Text
    default_deny: bool
    isolated: bool
    monitored: bool
    source: Source = "simulated"

class ImportBundle(Model):
    policies: Annotated[list[Policy],Field(max_length=100)] = []
    cloud_configs: Annotated[list[CloudConfig],Field(max_length=100)] = []
    network_segments: Annotated[list[Segment],Field(max_length=100)] = []

class Review(Model):
    decision: Literal["retain","revoke","investigate"]
    note: Long

class FindingCreate(Model):
    title: Text
    domain: Literal["Identity","Device","Network","Application","Data","Cloud","Monitoring","Vulnerability"]
    target: Text
    severity: Severity
    likelihood: Annotated[int,Field(ge=1,le=5)]
    impact: Annotated[int,Field(ge=1,le=5)]
    evidence: Long
    recommendation: Long
    owner: Text = "Unassigned"
    due_date: date | None = None

class FindingChange(Model):
    status: Literal["open","in_progress","accepted","resolved"]
    owner: Text
    due_date: date | None = None
    notes: OptionalText = ""

class EventCreate(Model):
    category: Literal["authentication","access","configuration","endpoint"]
    actor: Text
    target: Text
    outcome: Literal["success","failure","blocked","warning"]
    location: Text = "Local lab"
    detail: Long

class AlertChange(Model):
    status: Literal["new","acknowledged","closed"]

class IncidentCreate(Model):
    alert_id: int | None = None
    title: Text
    severity: Severity
    owner: Text = "Unassigned"
    summary: Long

class IncidentChange(Model):
    status: Literal["open","investigating","contained","resolved"]
    owner: Text
    summary: Long

class Note(Model):
    note: Long
