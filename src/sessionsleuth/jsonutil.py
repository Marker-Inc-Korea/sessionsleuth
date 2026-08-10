"""Strict JSON decoding shared by untrusted artifact and report boundaries."""

from __future__ import annotations

import json
from typing import Any


class StrictJsonError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _DuplicateKeyError(ValueError):
    pass


class _NonStandardConstantError(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKeyError(key)
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise _NonStandardConstantError(value)


def loads_strict(value: str) -> Any:
    try:
        return json.loads(
            value,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateKeyError as exc:
        raise StrictJsonError(
            "duplicate_json_key",
            "JSON contained a duplicate object key",
        ) from exc
    except _NonStandardConstantError as exc:
        raise StrictJsonError(
            "non_standard_json_constant",
            "JSON contained NaN or an infinite numeric constant",
        ) from exc
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise StrictJsonError("invalid_json", "value was not strict JSON") from exc
