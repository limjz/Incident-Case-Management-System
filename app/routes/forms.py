"""Pydantic models for every form. Unknown fields are rejected; strings are trimmed."""
from typing import Annotated, Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

Severity = Literal["low", "medium", "high", "critical"]
Note = Annotated[str, Field(min_length=1, max_length=5000)]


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


class TriageForm(_Form):
    note: Note


class EscalateForm(_Form):
    severity: Severity
    category: Annotated[str, Field(min_length=1, max_length=50)]
    handoff_note: Annotated[str, Field(min_length=1, max_length=2000)]


class NoteForm(_Form):
    """false positive, resolve"""
    note: Note


class ReopenForm(_Form):
    reason: Annotated[str, Field(min_length=1, max_length=2000)]


class EmptyForm(_Form):
    """take, close, delete: only the CSRF token is sent."""


def form_model(model: type[_Form]):
    """Dependency: validate the posted form (minus csrf_token) against model, or 400."""
    async def dependency(request: Request) -> _Form:
        form = await request.form()
        data = {}
        for key in form.keys():
            if key == "csrf_token":
                continue
            values = form.getlist(key)
            if len(values) != 1 or not isinstance(values[0], str):   # no repeats, no files
                raise HTTPException(status_code=400)
            data[key] = values[0]
        try:
            return model.model_validate(data)
        except ValidationError:
            raise HTTPException(status_code=400) from None
    return dependency
