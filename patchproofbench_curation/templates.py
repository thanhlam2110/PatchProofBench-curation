from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml


_DEFAULT_TEMPLATE = {
    "phi_block": "# TODO: specialize phi_block for this CWE after reproducer verification.\n",
    "phi_preserve": "regression_tests_pass\n",
    "notes": "No external template was found; curator must specialize manually.",
    "required_specialization": [
        "bind task-specific trace events",
        "bind exploit marker/payload from verified witness",
        "review postcondition before oracle compilation",
    ],
}


def _resource_root() -> Path:
    return Path(__file__).resolve().parents[1] / "resources"


@lru_cache(maxsize=1)
def load_template_library() -> dict[str, dict[str, Any]]:
    """Load postcondition templates from external YAML data.

    The proposal allows a per-CWE template library, but those templates must be
    specialized during curation. Keeping the library outside Python prevents the
    code from silently hard-coding final task postconditions.
    """
    path = _resource_root() / "postconditions" / "templates.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for cwe, tpl in data.items():
        if isinstance(tpl, dict):
            out[str(cwe)] = tpl
    return out


def template_for_cwe(cwe: str | None) -> dict[str, Any]:
    library = load_template_library()
    tpl = library.get(cwe or "") or _DEFAULT_TEMPLATE
    # Normalize keys and make it explicit that this is not a final postcondition.
    return {
        "phi_block": str(tpl.get("phi_block", _DEFAULT_TEMPLATE["phi_block"])),
        "phi_preserve": str(tpl.get("phi_preserve", _DEFAULT_TEMPLATE["phi_preserve"])),
        "notes": str(tpl.get("notes", _DEFAULT_TEMPLATE["notes"])),
        "required_specialization": tpl.get("required_specialization", _DEFAULT_TEMPLATE["required_specialization"]),
        "source": "external_template_library" if cwe in library else "missing_template_manual_required",
        "finality": "draft_needs_task_specific_specialization",
    }
