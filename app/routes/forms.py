"""Pydantic models for every form. Unknown fields are rejected; strings are trimmed."""
import re
from typing import Annotated, Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from starlette.datastructures import UploadFile

Severity = Literal["low", "medium", "high", "critical"]
Role = Literal["l1_analyst", "ir_lead", "manager", "admin"]
Note = Annotated[str, Field(min_length=1, max_length=5000)]
Reason = Annotated[str, Field(min_length=1, max_length=1000)]
NewPassword = Annotated[SecretStr, Field(min_length=12, max_length=256)]
MAX_EVIDENCE_BYTES = 5 * 1024 * 1024   # the same limit as the database check


class _Form(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginForm(_Form):
    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Annotated[str, Field(min_length=1, max_length=256)]


class ReportForm(_Form):
    title: Annotated[str, Field(min_length=1, max_length=200)]
    description: Annotated[str, Field(min_length=1, max_length=5000)]
    severity: Severity
    category: Annotated[str, Field(max_length=50)] = ""
    personal_data_involved: bool = False


class TriageForm(_Form):
    note: Note


class EscalateForm(_Form):
    severity: Severity
    category: Annotated[str, Field(min_length=1, max_length=50)]
    handoff_note: Annotated[str, Field(min_length=1, max_length=2000)]
    personal_data_involved: bool = False


class NoteForm(_Form):
    """false positive, resolve"""
    note: Note


class ReasonForm(_Form):
    """return to pool, take over, reopen, delete, activate, deactivate"""
    reason: Reason


class EmptyForm(_Form):
    """pick up, take, close: only the CSRF token is sent."""


class EvidenceForm(_Form):
    """The file itself is checked in evidence_form()."""
    description: Reason


class CreateUserForm(_Form):
    username: Annotated[str, Field(pattern=r"^[a-z0-9._-]{3,64}$")]
    email: Annotated[str, Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    display_name: Annotated[str, Field(min_length=1, max_length=100)]
    role: Role
    password: NewPassword
    reason: Reason


class ChangeRoleForm(_Form):
    role: Role
    reason: Reason


class DecisionForm(_Form):
    decision: Literal["approve", "reject"]


class PasswordForm(_Form):
    current_password: Annotated[SecretStr, Field(min_length=1, max_length=256)]
    new_password: NewPassword
    confirm_password: Annotated[SecretStr, Field(max_length=256)]


def _validate(model: type[_Form], form, skip: tuple[str, ...] = ("csrf_token",)) -> _Form:
    data = {}
    for key in form.keys():
        if key in skip:
            continue
        values = form.getlist(key)
        if len(values) != 1 or not isinstance(values[0], str):   # no repeats, no files
            raise HTTPException(status_code=400)
        data[key] = values[0]
    try:
        return model.model_validate(data)
    except ValidationError:
        raise HTTPException(status_code=400) from None


def form_model(model: type[_Form]):
    """Dependency: validate the posted form (minus csrf_token) against model, or 400."""
    async def dependency(request: Request) -> _Form:
        return _validate(model, await request.form())
    return dependency


def limit_upload(request: Request) -> None:
    """Dependency: refuse an oversized upload before the body is read. List it before verify_csrf."""
    length = request.headers.get("content-length", "")
    if not length.isdigit():
        raise HTTPException(status_code=400)
    if int(length) > MAX_EVIDENCE_BYTES + 64 * 1024:   # room for the other form fields
        raise HTTPException(status_code=413)


async def evidence_form(request: Request) -> dict:
    """Dependency: one file plus its description, as {filename, description, content}."""
    form = await request.form()
    description = _validate(EvidenceForm, form, skip=("csrf_token", "file")).description
    files = form.getlist("file")
    if len(files) != 1 or not isinstance(files[0], UploadFile):
        raise HTTPException(status_code=400)
    # Keep only the last part of the name, without control characters.
    name = re.sub(r"[\x00-\x1f\x7f]", "", re.split(r"[/\\]", files[0].filename or "")[-1]).strip()
    content = await files[0].read(MAX_EVIDENCE_BYTES + 1)
    if len(content) > MAX_EVIDENCE_BYTES:
        raise HTTPException(status_code=413)
    if not name or len(name) > 255 or not content:
        raise HTTPException(status_code=400)
    return {"filename": name, "description": description, "content": content}
