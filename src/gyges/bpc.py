from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from gyges.primitives import SplitMix64, mix_seed


def ceil_div(value: int, divisor: int) -> int:
    return (value + divisor - 1) // divisor


def _shuffle(values: list[int], seed: int) -> list[int]:
    rng = SplitMix64(seed)
    for i in range(len(values), 1, -1):
        j = rng.uniform_u32(i)
        values[i - 1], values[j] = values[j], values[i - 1]
    return values


def make_base_permutation(n: int, seed: int) -> list[int]:
    return _shuffle(list(range(n)), mix_seed(seed, 0xB9C0, 1))


def make_rotation(n: int, seed: int) -> list[int]:
    return _shuffle(list(range(n)), mix_seed(seed, 0xB9C0, 2))


def compose_permutation(
    base: list[int], rotation: list[int]
) -> tuple[list[int], list[int]]:
    if len(base) != len(rotation):
        raise ValueError("base and rotation sizes differ")
    row_for_column = [rotation[point] for point in base]
    column_for_row = [0] * len(base)
    for column, row in enumerate(row_for_column):
        column_for_row[row] = column
    return row_for_column, column_for_row


def make_base_rotation(
    n: int, seed: int
) -> tuple[list[int], list[int], list[int], list[int]]:
    base = make_base_permutation(n, seed)
    rotation = make_rotation(n, seed)
    row_for_column, column_for_row = compose_permutation(base, rotation)
    return base, rotation, row_for_column, column_for_row


def rotation_commit(session_id: str, party: int, contribution: bytes) -> str:
    digest = hashlib.sha256()
    digest.update(b"gyges/rotation/v1\0")
    digest.update(session_id.encode("ascii"))
    digest.update(party.to_bytes(1, "big"))
    digest.update(contribution)
    return digest.hexdigest()


def derive_rotation(n: int, session_id: str, contributions: list[bytes]) -> list[int]:
    if len(contributions) != 4 or any(len(value) != 32 for value in contributions):
        raise ValueError("rotation requires four 32-byte relay contributions")
    digest = hashlib.sha256()
    digest.update(b"gyges/rotation/v1\0")
    digest.update(session_id.encode("ascii"))
    for contribution in contributions:
        digest.update(contribution)
    seed = int.from_bytes(digest.digest()[:8], "little")
    return make_rotation(n, seed)


def matrix_params(n: int, alpha: int) -> dict[str, int]:
    matrix_rows = math.ceil(math.sqrt(n))
    matrix_cols = ceil_div(n, matrix_rows)
    row_weight = min(matrix_rows, max(1, math.ceil(math.sqrt(alpha))))
    col_weight = min(matrix_cols, max(1, ceil_div(alpha, row_weight)))
    return {
        "matrix_rows": matrix_rows,
        "matrix_cols": matrix_cols,
        "row_weight": row_weight,
        "col_weight": col_weight,
    }


def _toggle(values: list[int], value: int) -> list[int]:
    out = list(values)
    try:
        out.remove(value)
    except ValueError:
        out.append(value)
    out.sort()
    return out


def _sample_sparse_set(
    *, bound: int, target: int, seed: int, column: int, domain: int
) -> list[int]:
    target = min(target, bound)
    if target * 2 >= bound:
        values = list(range(bound))
        rng = SplitMix64(mix_seed(seed, column, domain, 0x5A7))
        for i in range(bound, 1, -1):
            j = rng.uniform_u32(i)
            values[i - 1], values[j] = values[j], values[i - 1]
        return sorted(values[:target])

    values: list[int] = []
    rng = SplitMix64(mix_seed(seed, column, domain, 0x5A7))
    while len(values) < target:
        need = target - len(values)
        for _ in range(need + need // 8 + 4):
            values.append(rng.uniform_u32(bound))
        values = sorted(set(values))
    return values[:target]


def column_key_tuple(
    *, seed: int, base: list[int], column: int, params: dict[str, int]
) -> list[dict[str, list[int]]]:
    point = base[column]
    target_row = point // params["matrix_cols"]
    target_col = point % params["matrix_cols"]
    row_mask = _sample_sparse_set(
        bound=params["matrix_rows"],
        target=params["row_weight"],
        seed=seed,
        column=column,
        domain=0xD0F00D01,
    )
    col_mask = _sample_sparse_set(
        bound=params["matrix_cols"],
        target=params["col_weight"],
        seed=seed,
        column=column,
        domain=0xD0F00D02,
    )
    return [
        {
            "row_mask": _toggle(row_mask, target_row),
            "col_mask": _toggle(col_mask, target_col),
        },
        {"row_mask": row_mask, "col_mask": col_mask},
        {"row_mask": row_mask, "col_mask": _toggle(col_mask, target_col)},
        {"row_mask": _toggle(row_mask, target_row), "col_mask": col_mask},
    ]


def build_bpc_key_shares(
    *, clients: int, seed: int, base: list[int], params: dict[str, int]
) -> list[dict[str, Any]]:
    by_party = [{"party": party, "components": {}} for party in range(4)]
    for component in range(4):
        for party in range(4):
            if component != party:
                by_party[party]["components"][str(component)] = []

    for column in range(clients):
        tuple_keys = column_key_tuple(
            seed=seed, base=base, column=column, params=params
        )
        for party in range(4):
            for component in range(4):
                if component != party:
                    by_party[party]["components"][str(component)].append(
                        tuple_keys[component]
                    )
    return by_party


def logical_dpf_key_bytes(clients: int, params: dict[str, int]) -> int:
    per_key = (
        8 + ceil_div(params["matrix_rows"], 8) + ceil_div(params["matrix_cols"], 8)
    )
    return clients * 4 * per_key


def eval_key_rows(
    key: dict[str, list[int]], *, rotation: list[int], matrix_cols: int
) -> list[int]:
    rows: list[int] = []
    for matrix_row in key["row_mask"]:
        base = matrix_row * matrix_cols
        for matrix_col in key["col_mask"]:
            point = base + matrix_col
            if point < len(rotation):
                rows.append(rotation[point])
    return sorted(set(rows))


def permutation_commitment(base: list[int], session_id: str) -> str:
    payload = json.dumps(base, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(
        b"gyges/base-bpc/v1\0" + session_id.encode("ascii") + payload
    ).hexdigest()
