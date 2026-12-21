"""Validate the provider inventory, including entries that have no release."""

from opendrp_connector.contract import validate_record

from .package import RESERVED, ROOT, check_contract, read, validate


def inventory():
    available = validate(sorted((ROOT / "packages").glob("*/")))
    seen = set(RESERVED)
    result = {}
    for path in [*available.values(), *sorted((ROOT / "catalog").glob("*/"))]:
        if path.name == "__pycache__" and not path.is_symlink():
            continue
        m = read(path / "connector.yaml")
        check_contract(m)
        slug = m["package"]
        if path.name != slug or slug in result or not m["functions"]:
            raise ValueError("Duplicate or invalid package")
        for row in m["functions"]:
            if row["function"] in seen:
                raise ValueError("Function collision")
            seen.add(row["function"])
            if path.parent.name == "catalog" and row["commercial"] != "unverified":
                raise ValueError("Catalog-only entries must remain blocked")
            header = {
                k: m[k] for k in ("package", "version", "schema", "protocol", "sdk")
            }
            validate_record(
                {**row, **header, "image_digest": "sha256:" + "0" * 64},
                platform=m["platform"],
            )
        plans = path / "plans.json"
        result[slug] = {**m, "plans": read(plans) if plans.exists() else []}
    return result


if __name__ == "__main__":
    import json

    print(json.dumps(inventory(), sort_keys=True, indent=2))
