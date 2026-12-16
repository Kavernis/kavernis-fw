"""Public DHCPv6 prefix delegation schema."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from kavernis.models.prefix_delegation import DuidType

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1

Uint32 = Annotated[int, Field(strict=True, ge=0, le=UINT32_MAX)]


class DuidConfig(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "if": {"properties": {"type": {"const": "raw"}}, "required": ["type"]},
            "then": {"required": ["value"]},
            "else": {"not": {"required": ["value"]}},
        },
    )

    type: DuidType = DuidType.AUTO
    value: (
        Annotated[
            str, Field(strict=True, pattern=r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){2,129}$")
        ]
        | None
    ) = None

    @model_validator(mode="after")
    def validate_value(self) -> "DuidConfig":
        if self.type is not DuidType.RAW:
            if "value" in self.model_fields_set:
                raise ValueError("duid.value is only allowed with type raw")
            return self
        if self.value is None:
            raise ValueError("raw DUID requires a colon-separated hexadecimal value")
        data = bytes.fromhex(self.value.replace(":", ""))
        kind = int.from_bytes(data[:2], "big")
        minimum = {1: 9, 2: 7, 3: 5, 4: 18}.get(kind, 3)
        exact: int | None
        if kind in (1, 3) and data[2:4] == b"\x00\x01":
            minimum = exact = 14 if kind == 1 else 10
        else:
            exact = 18 if kind == 4 else None
        if (
            kind == 0
            or len(data) < minimum
            or (exact is not None and len(data) != exact)
        ):
            raise ValueError("raw DUID has an invalid type or length")
        return self


class DelegatedSubnetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    interface: str = Field(strict=True, pattern=r"^[a-z][a-z0-9-]*$")
    sla_id: Uint32
    prefix_length: Literal[64] = 64
    suffix: int = Field(default=1, strict=True, ge=0, le=UINT64_MAX)

    @model_validator(mode="before")
    @classmethod
    def validate_prefix_length(cls, data: object) -> object:
        if isinstance(data, dict) and "prefix_length" in data:
            value = data["prefix_length"]
            if type(value) is not int or value != 64:
                raise ValueError("initial DHCPv6-PD support requires downstream /64")
        return data


class PrefixAssociationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    iaid: Uint32 | None = None
    requested_prefix_length: int | None = Field(default=None, strict=True, ge=8, le=64)
    subnets: tuple[DelegatedSubnetConfig, ...] = Field(min_length=1)
