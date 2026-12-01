import json

import pytest

from szl_khipu_scholar.corpus import load_manifest


@pytest.mark.parametrize("field", ["trained", "disputed"])
@pytest.mark.parametrize("value", ["false", "true", 0, 1, 0.0, None, [], {}])
def test_manifest_rejects_non_boolean_flags(tmp_path, field, value):
    path = tmp_path / "manifest.json"
    row = {"doc_id": "example", "sha256": "0" * 64, field: value}
    path.write_text(json.dumps([row]), encoding="utf-8")

    with pytest.raises(ValueError, match=field):
        load_manifest(path)


@pytest.mark.parametrize("wrapper", [None, "entries", "documents"])
def test_manifest_preserves_booleans_and_default(tmp_path, wrapper):
    rows = [
        {"doc_id": "training", "sha256": "1" * 64, "trained": True, "disputed": False},
        {"doc_id": "catalogue", "sha256": "2" * 64, "trained": False, "disputed": True},
        {"doc_id": "omitted", "sha256": "3" * 64},
    ]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({wrapper: rows} if wrapper else rows), encoding="utf-8")

    entries = load_manifest(path)

    assert [(row.trained, row.disputed) for row in entries] == [
        (True, False), (False, True), (False, False)
    ]
