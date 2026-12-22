"""The public catalog must list each model id once."""

from unittest.mock import patch

from tests._stream_test_utils import BaseBridgeTest


def _catalog_model(name: str) -> dict:
    return {
        "publicName": name,
        "organization": "org",
        "capabilities": {"outputCapabilities": {"text": True}},
    }


class TestCatalogDedupe(BaseBridgeTest):
    async def test_models_endpoint_lists_unique_ids(self) -> None:
        # The scraped catalog carries the same publicName on several variants.
        fake = [_catalog_model("model-a"), _catalog_model("model-a"), _catalog_model("model-b")]
        with patch.object(self.main, "get_models", return_value=fake):
            r = await self.main.list_models({"key": "k", "name": "n", "rpm": 60})
        self.assertEqual([m["id"] for m in r["data"]], ["model-a", "model-b"])

    async def test_ollama_tags_lists_unique_ids(self) -> None:
        fake = [_catalog_model("model-a"), _catalog_model("model-a"), _catalog_model("model-b")]
        with patch.object(self.main, "get_models", return_value=fake):
            r = await self.main.ollama_tags({"key": "k", "name": "n", "rpm": 60})
        self.assertEqual([m["name"] for m in r["models"]], ["model-a", "model-b"])

    async def test_the_real_catalog_has_no_duplicates(self) -> None:
        import json

        models = json.loads(
            __import__("pathlib").Path("models.json").read_text(encoding="utf-8")
        )
        names = [
            m.get("publicName")
            for m in models
            if m.get("publicName")
            and m.get("organization")
            and (m.get("capabilities") or {}).get("outputCapabilities", {}).get("text")
        ]
        self.assertEqual(len(names), len(set(names)), "duplicate ids in the shipped catalog")
