# Copyright 2024 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for deterministic CRT/FLIRT library filtering in --mode light."""

from __future__ import annotations

import types

from xrefer.core import analyzer
from xrefer.llm import base
from xrefer.llm import cluster_analyzer


def _make_stub_xrefer(mode: str, lang_id: str) -> analyzer.XRefer:
    xrefer_analyzer = object.__new__(analyzer.XRefer)
    xrefer_analyzer.mode = mode
    xrefer_analyzer.lang = types.SimpleNamespace(
        id=lang_id,
        lib_refs=[(0x1000, "std::initlocks", 1, "uncategorized")],
    )
    xrefer_analyzer.settings = {"enable_exclusions": True, "analysis_options": {}}
    xrefer_analyzer.excluded_entities = set()
    xrefer_analyzer.llm_lookups = True
    xrefer_analyzer.report_data_mode = "none"
    xrefer_analyzer.categories = {"libs": {}, "lib_categories": []}
    xrefer_analyzer.entities = [
        ("uncategorized", "std::initlocks", 1, ""),
        ("api", "InternetOpenW", 2, ""),
    ]
    xrefer_analyzer.reverse_entity_lookup_index = {
        "std::initlocks": 0,
        "InternetOpenW": 1,
    }
    xrefer_analyzer.lib_refs = []
    xrefer_analyzer.global_xrefs = {
        0x401000: {
            xrefer_analyzer.DIRECT_XREFS: {
                "libs": {0},
                "imports": set(),
                "strings": set(),
                "capa": set(),
            },
        },
        0x402000: {
            xrefer_analyzer.DIRECT_XREFS: {
                "libs": set(),
                "imports": {1},
                "strings": set(),
                "capa": set(),
            },
        },
    }
    return xrefer_analyzer


def test_light_mode_lang_default_skips_uncategorized_libs_in_clustering() -> None:
    xrefer_analyzer = _make_stub_xrefer("light", "lang_default")
    assert xrefer_analyzer._cluster_xref_types() == ("imports", "strings", "capa")

    xrefer_analyzer.generate_list_of_non_excluded_functions()
    # 0x401000 has only CRT 'libs' -> skipped; 0x402000 has 'imports' -> kept.
    assert xrefer_analyzer.artifact_functions == {0x402000}

    captured: dict[str, set[int]] = {}
    xrefer_analyzer.analyze_clusters = (
        lambda entities, force_no_cache=False: captured.__setitem__("entities", set(entities))
    )

    original_config = cluster_analyzer.ClusterAnalyzer.current_config
    cluster_analyzer.ClusterAnalyzer.current_config = base.ModelConfig(
        model_id="gemini/x",
        api_key="k",
    )
    try:
        xrefer_analyzer.cluster_all_non_excluded(save=False)
    finally:
        cluster_analyzer.ClusterAnalyzer.current_config = original_config
    assert captured["entities"] == {1}


def test_light_mode_rust_and_full_mode_preserve_lib_refs() -> None:
    rust_analyzer = _make_stub_xrefer("light", "lang_rust")
    assert "libs" in rust_analyzer._cluster_xref_types()
    rust_analyzer.generate_list_of_non_excluded_functions()
    assert rust_analyzer.artifact_functions == {0x401000, 0x402000}

    full_analyzer = _make_stub_xrefer("full", "lang_default")
    assert "libs" in full_analyzer._cluster_xref_types()
    full_analyzer.generate_list_of_non_excluded_functions()
    assert full_analyzer.artifact_functions == {0x401000, 0x402000}


def test_sift_libs_suppresses_uncategorized_warning_spam_in_light_mode(
    monkeypatch,
) -> None:
    xrefer_analyzer = _make_stub_xrefer("light", "lang_default")
    xrefer_analyzer.set_and_get_entity_index = lambda _entity: 0
    logged: list[str] = []
    monkeypatch.setattr(analyzer, "log", logged.append)

    xrefer_analyzer.sift_libs()
    assert xrefer_analyzer.lib_refs == [analyzer.Reference(0x1000, 0, 1)]
    assert not any("Failed to categorize library" in msg for msg in logged)
