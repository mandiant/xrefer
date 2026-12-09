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

from xrefer.core.analyzer import Reference, XRefer


def _make_stub_xrefer(mode: str, lang_id: str) -> XRefer:
    xr = object.__new__(XRefer)
    xr.mode = mode
    xr.lang = types.SimpleNamespace(id=lang_id, lib_refs=[(0x1000, "std::initlocks", 1, "uncategorized")])
    xr.settings = {"enable_exclusions": True, "analysis_options": {}}
    xr.excluded_entities = set()
    xr.llm_lookups = True
    xr.report_data_mode = "none"
    xr.categories = {"libs": {}, "lib_categories": []}
    xr.entities = [
        ("uncategorized", "std::initlocks", 1, ""),
        ("api", "InternetOpenW", 2, ""),
    ]
    xr.reverse_entity_lookup_index = {
        "std::initlocks": 0,
        "InternetOpenW": 1,
    }
    xr.lib_refs = []
    xr.global_xrefs = {
        0x401000: {
            xr.DIRECT_XREFS: {
                "libs": {0},
                "imports": set(),
                "strings": set(),
                "capa": set(),
            },
        },
        0x402000: {
            xr.DIRECT_XREFS: {
                "libs": set(),
                "imports": {1},
                "strings": set(),
                "capa": set(),
            },
        },
    }
    return xr


def test_light_mode_lang_default_skips_uncategorized_libs_in_clustering():
    xr = _make_stub_xrefer("light", "lang_default")
    assert xr._cluster_xref_types() == ("imports", "strings", "capa")

    xr.generate_list_of_non_excluded_functions()
    # 0x401000 has only CRT 'libs' -> skipped; 0x402000 has 'imports' -> kept.
    assert xr.artifact_functions == {0x402000}

    captured = {}
    xr.analyze_clusters = lambda entities, force_no_cache=False: captured.__setitem__("entities", set(entities))
    from xrefer.llm.base import ModelConfig
    from xrefer.llm.cluster_analyzer import ClusterAnalyzer

    orig_cfg = ClusterAnalyzer.current_config
    ClusterAnalyzer.current_config = ModelConfig(model_id="gemini/x", api_key="k")
    try:
        xr.cluster_all_non_excluded(save=False)
    finally:
        ClusterAnalyzer.current_config = orig_cfg
    assert captured["entities"] == {1}


def test_light_mode_rust_and_full_mode_preserve_lib_refs():
    xr_rust = _make_stub_xrefer("light", "lang_rust")
    assert "libs" in xr_rust._cluster_xref_types()
    xr_rust.generate_list_of_non_excluded_functions()
    assert xr_rust.artifact_functions == {0x401000, 0x402000}

    xr_full = _make_stub_xrefer("full", "lang_default")
    assert "libs" in xr_full._cluster_xref_types()
    xr_full.generate_list_of_non_excluded_functions()
    assert xr_full.artifact_functions == {0x401000, 0x402000}


def test_sift_libs_suppresses_uncategorized_warning_spam_in_light_mode(monkeypatch):
    xr = _make_stub_xrefer("light", "lang_default")
    xr.set_and_get_entity_index = lambda ent: 0
    logged = []
    monkeypatch.setattr("xrefer.core.analyzer.log", logged.append)

    xr.sift_libs()
    assert xr.lib_refs == [Reference(0x1000, 0, 1)]
    assert not any("Failed to categorize library" in msg for msg in logged)
