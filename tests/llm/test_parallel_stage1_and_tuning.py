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

"""Unit tests for Stage 1 parallel batching, XML dedup, timeouts, and reasoning config."""

from __future__ import annotations

import threading
import types
from contextlib import contextmanager

import litellm

import xrefer.llm.processor as proc_mod
from xrefer.cli import build_settings_overrides
from xrefer.core.analyzer import XRefer
from xrefer.core.clusters import FunctionalCluster as FC
from xrefer.llm.base import ModelConfig, PromptType, resolve_model_configs
from xrefer.llm.cluster_analyzer import ClusterAnalyzer
from xrefer.llm.processor import LLMProcessor


def test_partition_cluster_ids_balances_uneven_tail():
    ids = list(range(1, 32))  # 31 clusters with batch_size=12 -> 3 balanced batches
    batches = ClusterAnalyzer._partition_cluster_ids(ids, 12, balanced=True)
    assert [len(b) for b in batches] == [11, 10, 10]
    assert [i for b in batches for i in b] == ids


def test_resolve_stage1_workers_local_vs_hosted(monkeypatch):
    monkeypatch.delenv("XREFER_STAGE1_WORKERS", raising=False)
    obj = types.SimpleNamespace(settings={"analysis_options": {}})
    assert ClusterAnalyzer._resolve_stage1_workers("vertex_ai/gemini-3.7-flash", 1, obj) == 1
    assert ClusterAnalyzer._resolve_stage1_workers("vertex_ai/gemini-3.7-flash", 4, obj) == 4
    assert ClusterAnalyzer._resolve_stage1_workers("ollama_chat/gemma3:4b", 4, obj) == 1

    obj_local_base = types.SimpleNamespace(settings={"api_base": "http://127.0.0.1:8000/v1", "analysis_options": {}})
    assert ClusterAnalyzer._resolve_stage1_workers("openai/local", 4, obj_local_base) == 1

    monkeypatch.setenv("XREFER_STAGE1_WORKERS", "8")
    assert ClusterAnalyzer._resolve_stage1_workers("vertex_ai/gemini-3.7-flash", 3, obj) == 3


def test_hosted_timeout_and_reasoning_effort_kwargs(monkeypatch):
    monkeypatch.setattr("litellm.get_model_info", lambda _m: {"max_output_tokens": 8192})
    kw_def = LLMProcessor()._build_lm_kwargs(ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key=""))
    assert kw_def["timeout"] == 60.0
    assert "reasoning_effort" not in kw_def

    kw_tuned = LLMProcessor()._build_lm_kwargs(
        ModelConfig(
            model_id="vertex_ai/gemini-3.7-flash",
            api_key="",
            reasoning_effort="low",
            request_timeout_s=40.0,
        )
    )
    assert kw_tuned["timeout"] == 40.0
    assert kw_tuned["reasoning_effort"] == "low"

    monkeypatch.setattr("xrefer.llm.ollama.model_context_length", lambda *a, **k: 8192)
    kw_ollama = LLMProcessor()._build_lm_kwargs(
        ModelConfig(model_id="ollama_chat/gemma3:4b", api_key="", reasoning_effort="low")
    )
    assert "reasoning_effort" not in kw_ollama
    assert kw_ollama["timeout"] == 1800
    assert kw_ollama["think"] is False


def test_thread_lm_context_isolates_concurrent_threads(monkeypatch):
    created = []
    seen_per_thread = {}

    class _FakeLM:
        def __init__(self, **kw):
            self.kw = kw
            created.append(kw)

    monkeypatch.setattr(proc_mod.dspy, "LM", _FakeLM)
    monkeypatch.setattr(proc_mod, "ClusterAnalyzerModule", lambda: (lambda cluster_data="": types.SimpleNamespace(model_dump=lambda: {"clusters": {"cluster_1": {}}})))

    captured_lms = []
    orig_ctx = proc_mod.dspy.context

    @contextmanager
    def _spy_ctx(**kw):
        captured_lms.append((threading.get_ident(), kw.get("lm")))
        with orig_ctx(**kw):
            yield

    monkeypatch.setattr(proc_mod.dspy, "context", _spy_ctx)

    proc = LLMProcessor()
    proc.config = ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key="k")
    proc._lm_kwargs = {"model": "vertex_ai/gemini-3.7-flash", "cache_seed": 123}
    proc.lm = _FakeLM(model="base")

    def _worker(tag: str) -> None:
        with proc.thread_lm_context(uncached=True, extra_kwargs={"reasoning_effort": tag}):
            seen_per_thread[tag] = proc._thread_local.lm
            proc._process_single(["blob"], PromptType.CLUSTER_ANALYZER)

    t1 = threading.Thread(target=_worker, args=("minimal",))
    t2 = threading.Thread(target=_worker, args=("low",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert seen_per_thread["minimal"].kw["reasoning_effort"] == "minimal"
    assert seen_per_thread["low"].kw["reasoning_effort"] == "low"
    assert seen_per_thread["minimal"].kw["cache"] is False
    assert getattr(proc._thread_local, "lm", None) is None
    assert len({id(lm) for _, lm in captured_lms}) == 2


def test_format_cluster_data_deduplicates_shared_functions_deterministically():
    class _Obj:
        settings = {"enable_exclusions": False}
        _backend = type("_B", (), {"filetype": lambda self: "PE"})()

        def get_apis_for_function(self, n):
            return ["kernel32.CreateFileW"] if n == 0x2000 else []

        def get_libs_for_function(self, n):
            return []

        def get_strings_for_function(self, n):
            return ["C:\\temp\\payload.dat"] if n == 0x2000 else []

        def get_capa_for_function(self, n):
            return []

        def get_direct_calls(self, a, n):
            return []

    FC.reset_id_counter()
    c1 = FC(0x1000)
    c1.nodes = {0x1000, 0x2000}
    c2 = FC(0x3000)
    c2.nodes = {0x3000, 0x2000}

    p1 = ClusterAnalyzer.format_cluster_data([c1, c2], _Obj(), respond_for_ids={c1.id})
    p2 = ClusterAnalyzer.format_cluster_data([c1, c2], _Obj(), respond_for_ids={c2.id})

    assert p1.count("C:\\temp\\payload.dat") == 1
    assert "[see Function 0x2000 artifacts above]" in p1
    end = p1.rindex("</CLUSTER>") + len("</CLUSTER>")
    assert p1[:end] == p2[:end]


def test_parallel_stage1_analyze_clusters_merges_all_batches(monkeypatch):
    monkeypatch.setattr("litellm.token_counter", lambda model=None, **kw: 200)
    monkeypatch.setattr(
        "litellm.get_model_info",
        lambda m: {"max_input_tokens": 1_000_000, "max_output_tokens": 8192, "max_tokens": 8192},
    )

    FC.reset_id_counter()
    clusters = []
    for i in range(6):
        c = FC(0x1000 * (i + 1))
        c.nodes = {0x1000 * (i + 1)}
        clusters.append(c)

    class _ParallelProc:
        config = ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key="k")
        lm = object()

        @contextmanager
        def thread_lm_context(self, **kw):
            yield

        @contextmanager
        def uncached_lm(self):
            yield

        def render_request_messages(self, _pt, item):
            return [{"role": "user", "content": item}]

        def process_items(self, item, prompt_type=None, ignore_token_limit=False):
            if prompt_type == PromptType.BINARY_SYNTHESIZER:
                return {
                    "binary_description": "desc",
                    "binary_category": "Utility",
                    "binary_report": "report",
                }
            # Extract cluster IDs from tail note "... IDs 1,2,3"
            tail = item.rsplit("with IDs ", 1)[1].split(".", 1)[0]
            out = {}
            for cid in tail.split(","):
                out[f"cluster_{cid.strip()}"] = {
                    "label": f"L{cid.strip()}",
                    "description": "d",
                    "relationships": "",
                    "function_prefix": "p_",
                    "library_or_runtime": 0,
                    "mitre_attack": [],
                }
            return {"clusters": out}

    obj = types.SimpleNamespace(
        settings={
            "enable_exclusions": False,
            "analysis_options": {
                "cluster_context_mode": "full",
                "stage1_workers": 3,
                "skip_llm_preflight": True,
            },
        },
        _backend=type("_B", (), {"filetype": lambda self: "PE"})(),
        cluster_analysis_failure=None,
        cluster_token_budget_exceeded=None,
        get_apis_for_function=lambda n: [],
        get_libs_for_function=lambda n: [],
        get_strings_for_function=lambda n: [],
        get_capa_for_function=lambda n: [],
        get_direct_calls=lambda a, n: [],
    )
    monkeypatch.setattr(ClusterAnalyzer, "current_config", _ParallelProc.config)
    monkeypatch.setattr(ClusterAnalyzer, "_processor", _ParallelProc())

    res = ClusterAnalyzer.analyze_clusters(clusters, obj, batch_size=2)
    assert set(res["clusters"].keys()) == {f"cluster_{c.id}" for c in clusters}
    assert res["binary_category"] == "Utility"


def test_skip_preflight_bypasses_auth_and_connectivity(monkeypatch):
    monkeypatch.setattr(litellm, "completion", lambda **k: (_ for _ in ()).throw(AssertionError("must not call")))
    monkeypatch.setattr(proc_mod, "check_internet_connectivity", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not probe")))

    obj = types.SimpleNamespace(settings={"analysis_options": {"skip_llm_preflight": True}})
    proc = LLMProcessor()
    proc.config = ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key="", skip_preflight=True)
    assert ClusterAnalyzer._preflight_auth(proc, obj) is True
    proc._preflight_connectivity()


def test_cli_analysis_options_and_skip_save(monkeypatch):
    args = types.SimpleNamespace(
        model="vertex_ai/gemini-3.7-flash",
        api_key=None,
        api_base=None,
        llm=None,
        git_lookups=None,
        capa=None,
        trace=None,
        user_xrefs=None,
        light_model=None,
        light_api_key=None,
        reasoning_effort="low",
        llm_timeout=40.0,
        stage1_workers=6,
        stage1_batch_size=12,
        skip_llm_preflight=True,
        skip_save=True,
    )
    ov = build_settings_overrides(args)
    assert ov["analysis_options"] == {
        "reasoning_effort": "low",
        "llm_timeout_s": 40.0,
        "stage1_workers": 6,
        "cluster_batch_size": 12,
        "skip_llm_preflight": True,
        "skip_save": True,
    }
    heavy, light = resolve_model_configs({"llm_model_id": "vertex_ai/gemini-3.7-flash", **ov})
    assert heavy.reasoning_effort == "low"
    assert heavy.request_timeout_s == 40.0
    assert heavy.skip_preflight is True
    assert light.skip_preflight is True

    xr = object.__new__(XRefer)
    xr.settings = {"analysis_options": {"skip_save": True}}
    assert xr._should_persist_analysis() is False
    xr.settings = {"analysis_options": {"skip_save": False}}
    monkeypatch.setenv("XREFER_NO_SAVE", "1")
    assert xr._should_persist_analysis() is False
