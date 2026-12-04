"""Declarative import settings. Paths are dictionary lookups only."""

from pydantic import BaseModel, ConfigDict, Field, model_validator
from .schema import Event, Details, Label


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Scope(Settings):
    tools: list[Label]
    delegates: list[Label]
    privileges: list[Label]


class Policy(Settings):
    name: Label
    version: Label
    agents: dict[Label, Scope]
    allowed_destinations: list[Label]
    approval_required: list[Label]
    credential_grants: list[tuple[Label, Label, Label]]


class Mapping(Settings):
    name: Label
    fields: dict[Label, Label]
    values: dict[Label, dict[Label, Label]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_targets(self):
        targets = set(Event.model_fields) | {
            "details." + k for k in Details.model_fields
        }
        if set(self.fields) - targets or set(self.values) - self.fields.keys():
            raise ValueError("Unknown mapping target")
        if "details" in self.fields and any(
            k.startswith("details.") for k in self.fields
        ):
            raise ValueError("Map details or its individual fields")
        return self

    def translate(self, record):
        if not isinstance(record, dict):
            raise ValueError("Expected an event object.")
        out = {}
        for target, path in self.fields.items():
            value = record
            for segment in path.split("."):
                value = value.get(segment) if isinstance(value, dict) else None
            if value is None:
                continue
            if isinstance(value, str):
                value = self.values.get(target, {}).get(value, value)
            if target.startswith("details."):
                out.setdefault("details", {})[target.split(".")[1]] = value
            else:
                out[target] = value
        return out
