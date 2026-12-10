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

"""Unit tests for Stage 1 parallel batching, XML dedup, timeouts, and config."""

from __future__ import annotations

import contextlib
import threading
import types

import litellm

from xrefer import cli
from xrefer.core import analyzer
from xrefer.core import clusters
from xrefer.llm import base
from xrefer.llm import cluster_analyzer
from xrefer.llm import ollama
from xrefer.llm import processor


def _raise_unexpected_call(*_args, **_kwargs):
    raise AssertionError("unexpected network or LLM call")


class _StubBackend:
    def filetype(self) -> str:
        return "PE"


class _PromptStubXRefer:
    settings = {"enable_exclusions": False}
    _backend = _StubBackend()

    def get_apis_for_function(self, func_addr: int) -> list[str]:
        return ["kernel32.CreateFileW"] if func_addr == 0x2000 else []

    def get_libs_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_strings_for_function(self, func_addr: int) -> list[str]:
        return ["C:\\temp\\payload.dat"] if func_addr == 0x2000 else []

    def get_capa_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_direct_calls(self, _api_name: str, _func_addr: int) -> list[tuple[str, int]]:
        return []


class _ParallelStubProcessor:
    config = base.ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key="key")
    lm = object()

    @contextlib.contextmanager
    def thread_lm_context(self, **_kwargs):
        yield

    @contextlib.contextmanager
    def uncached_lm(self):
        yield

    def render_request_messages(self, _prompt_type, item: str) -> list[dict[str, str]]:
        return [{"role": "user", "content": item}]

    def process_items(
        self,
        item: str,
        prompt_type: base.PromptType | None = None,
        ignore_token_limit: bool = False,
    ) -> dict[str, object]:
        del ignore_token_limit
        if prompt_type == base.PromptType.BINARY_SYNTHESIZER:
            return {
                "binary_description": "desc",
                "binary_category": "Utility",
                "binary_report": "report",
            }
        # Extract requested cluster IDs from tail note "... IDs 1,2,3."
        tail_ids = item.rsplit("with IDs ", 1)[1].split(".", 1)[0]
        parsed_clusters = {}
        for cluster_id_text in tail_ids.split(","):
            trimmed_id = cluster_id_text.strip()
            parsed_clusters[f"cluster_{trimmed_id}"] = {
                "label": f"Label{trimmed_id}",
                "description": "summary",
                "relationships": "",
                "function_prefix": "fn_",
                "library_or_runtime": 0,
                "mitre_attack": [],
            }
        return {"clusters": parsed_clusters}


class _ParallelStubXRefer:
    def __init__(self) -> None:
        self.settings = {
            "enable_exclusions": False,
            "analysis_options": {
                "cluster_context_mode": "full",
                "stage1_workers": 3,
                "skip_llm_preflight": True,
            },
        }
        self._backend = _StubBackend()
        self.cluster_analysis_failure = None
        self.cluster_token_budget_exceeded = None

    def get_apis_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_libs_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_strings_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_capa_for_function(self, _func_addr: int) -> list[str]:
        return []

    def get_direct_calls(self, _api_name: str, _func_addr: int) -> list[tuple[str, int]]:
        return []


def test_partition_cluster_ids_balances_uneven_tail() -> None:
    cluster_ids = list(range(1, 32))
    batches = cluster_analyzer._partition_cluster_ids(cluster_ids, 12, balanced=True)
    assert [len(batch) for batch in batches] == [11, 10, 10]
    assert [cluster_id for batch in batches for cluster_id in batch] == cluster_ids


def test_resolve_stage1_workers_local_vs_hosted(monkeypatch) -> None:
    monkeypatch.delenv("XREFER_STAGE1_WORKERS", raising=False)
    hosted_analyzer = types.SimpleNamespace(settings={"analysis_options": {}})
    resolve_workers = cluster_analyzer._resolve_stage1_workers
    assert resolve_workers("vertex_ai/gemini-3.7-flash", 1, hosted_analyzer) == 1
    assert resolve_workers("vertex_ai/gemini-3.7-flash", 4, hosted_analyzer) == 4
    assert resolve_workers("ollama_chat/gemma3:4b", 4, hosted_analyzer) == 1

    local_base_analyzer = types.SimpleNamespace(
        settings={"api_base": "http://127.0.0.1:8000/v1", "analysis_options": {}},
    )
    assert resolve_workers("openai/local", 4, local_base_analyzer) == 1

    monkeypatch.setenv("XREFER_STAGE1_WORKERS", "8")
    assert resolve_workers("vertex_ai/gemini-3.7-flash", 3, hosted_analyzer) == 3


def test_hosted_timeout_and_reasoning_effort_kwargs(monkeypatch) -> None:
    monkeypatch.setattr(litellm, "get_model_info", lambda _model_id: {"max_output_tokens": 8192})
    default_kwargs = processor.LLMProcessor()._build_lm_kwargs(
        base.ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key=""),
    )
    assert default_kwargs["timeout"] == 60.0
    assert "reasoning_effort" not in default_kwargs

    tuned_kwargs = processor.LLMProcessor()._build_lm_kwargs(
        base.ModelConfig(
            model_id="vertex_ai/gemini-3.7-flash",
            api_key="",
            reasoning_effort="low",
            request_timeout_s=40.0,
        ),
    )
    assert tuned_kwargs["timeout"] == 40.0
    assert tuned_kwargs["reasoning_effort"] == "low"

    monkeypatch.setattr(ollama, "model_context_length", lambda *_args, **_kwargs: 8192)
    ollama_kwargs = processor.LLMProcessor()._build_lm_kwargs(
        base.ModelConfig(model_id="ollama_chat/gemma3:4b", api_key="", reasoning_effort="low"),
    )
    assert "reasoning_effort" not in ollama_kwargs
    assert ollama_kwargs["timeout"] == 1800
    assert ollama_kwargs["think"] is False


def test_thread_lm_context_isolates_concurrent_threads(monkeypatch) -> None:
    seen_per_thread = {}

    class _FakeLM:
        def __init__(self, **lm_kwargs):
            self.kwargs = lm_kwargs

    def _fake_cluster_analyzer_module():
        def _run_module(cluster_data: str = ""):
            del cluster_data
            return types.SimpleNamespace(model_dump=lambda: {"clusters": {"cluster_1": {}}})

        return _run_module

    monkeypatch.setattr(processor.dspy, "LM", _FakeLM)
    monkeypatch.setattr(processor, "ClusterAnalyzerModule", _fake_cluster_analyzer_module)

    captured_lms = []
    original_context = processor.dspy.context

    @contextlib.contextmanager
    def _spy_context(**context_kwargs):
        captured_lms.append((threading.get_ident(), context_kwargs.get("lm")))
        with original_context(**context_kwargs):
            yield

    monkeypatch.setattr(processor.dspy, "context", _spy_context)

    llm_processor = processor.LLMProcessor()
    llm_processor.config = base.ModelConfig(model_id="vertex_ai/gemini-3.7-flash", api_key="key")
    llm_processor._lm_kwargs = {"model": "vertex_ai/gemini-3.7-flash", "cache_seed": 123}
    llm_processor.lm = _FakeLM(model="base")

    def _run_worker(reasoning_tag: str) -> None:
        with llm_processor.thread_lm_context(
            uncached=True,
            extra_kwargs={"reasoning_effort": reasoning_tag},
        ):
            seen_per_thread[reasoning_tag] = llm_processor._thread_local.lm
            llm_processor._process_single(["blob"], base.PromptType.CLUSTER_ANALYZER)

    first_thread = threading.Thread(target=_run_worker, args=("minimal",))
    second_thread = threading.Thread(target=_run_worker, args=("low",))
    first_thread.start()
    second_thread.start()
    first_thread.join()
    second_thread.join()

    assert seen_per_thread["minimal"].kwargs["reasoning_effort"] == "minimal"
    assert seen_per_thread["low"].kwargs["reasoning_effort"] == "low"
    assert seen_per_thread["minimal"].kwargs["cache"] is False
    assert getattr(llm_processor._thread_local, "lm", None) is None
    assert len({id(lm_instance) for _, lm_instance in captured_lms}) == 2


def test_format_cluster_data_deduplicates_shared_functions_deterministically() -> None:
    clusters.FunctionalCluster.reset_id_counter()
    first_cluster = clusters.FunctionalCluster(0x1000)
    first_cluster.nodes = {0x1000, 0x2000}
    second_cluster = clusters.FunctionalCluster(0x3000)
    second_cluster.nodes = {0x3000, 0x2000}

    prompt_for_first = cluster_analyzer.ClusterAnalyzer.format_cluster_data(
        [first_cluster, second_cluster],
        _PromptStubXRefer(),
        respond_for_ids={first_cluster.id},
    )
    prompt_for_second = cluster_analyzer.ClusterAnalyzer.format_cluster_data(
        [first_cluster, second_cluster],
        _PromptStubXRefer(),
        respond_for_ids={second_cluster.id},
    )

    assert prompt_for_first.count("C:\\temp\\payload.dat") == 1
    assert "[see Function 0x2000 artifacts above]" in prompt_for_first
    corpus_end = prompt_for_first.rindex("</CLUSTER>") + len("</CLUSTER>")
    assert prompt_for_first[:corpus_end] == prompt_for_second[:corpus_end]


def test_parallel_stage1_analyze_clusters_merges_all_batches(monkeypatch) -> None:
    monkeypatch.setattr(litellm, "token_counter", lambda model=None, **_kwargs: 200)
    monkeypatch.setattr(
        litellm,
        "get_model_info",
        lambda _model: {
            "max_input_tokens": 1_000_000,
            "max_output_tokens": 8192,
            "max_tokens": 8192,
        },
    )

    clusters.FunctionalCluster.reset_id_counter()
    cluster_list = []
    for index in range(6):
        cluster_item = clusters.FunctionalCluster(0x1000 * (index + 1))
        cluster_item.nodes = {0x1000 * (index + 1)}
        cluster_list.append(cluster_item)

    monkeypatch.setattr(
        cluster_analyzer.ClusterAnalyzer,
        "current_config",
        _ParallelStubProcessor.config,
    )
    monkeypatch.setattr(
        cluster_analyzer.ClusterAnalyzer,
        "_processor",
        _ParallelStubProcessor(),
    )

    analysis_result = cluster_analyzer.ClusterAnalyzer.analyze_clusters(
        cluster_list,
        _ParallelStubXRefer(),
        batch_size=2,
    )
    expected_keys = {f"cluster_{item.id}" for item in cluster_list}
    assert set(analysis_result["clusters"].keys()) == expected_keys
    assert analysis_result["binary_category"] == "Utility"


def test_skip_preflight_bypasses_auth_and_connectivity(monkeypatch) -> None:
    monkeypatch.setattr(litellm, "completion", _raise_unexpected_call)
    monkeypatch.setattr(processor, "check_internet_connectivity", _raise_unexpected_call)

    stub_analyzer = types.SimpleNamespace(
        settings={"analysis_options": {"skip_llm_preflight": True}},
    )
    llm_processor = processor.LLMProcessor()
    llm_processor.config = base.ModelConfig(
        model_id="vertex_ai/gemini-3.7-flash",
        api_key="",
        skip_preflight=True,
    )
    assert cluster_analyzer.ClusterAnalyzer._preflight_auth(llm_processor, stub_analyzer) is True
    llm_processor._preflight_connectivity()


def test_cli_analysis_options_and_skip_save(monkeypatch) -> None:
    parsed_args = types.SimpleNamespace(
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
    overrides = cli.build_settings_overrides(parsed_args)
    assert overrides["analysis_options"] == {
        "reasoning_effort": "low",
        "llm_timeout_s": 40.0,
        "stage1_workers": 6,
        "cluster_batch_size": 12,
        "skip_llm_preflight": True,
        "skip_save": True,
    }
    heavy_config, light_config = base.resolve_model_configs(
        {"llm_model_id": "vertex_ai/gemini-3.7-flash", **overrides},
    )
    assert heavy_config.reasoning_effort == "low"
    assert heavy_config.request_timeout_s == 40.0
    assert heavy_config.skip_preflight is True
    assert light_config.skip_preflight is True

    xrefer_analyzer = object.__new__(analyzer.XRefer)
    xrefer_analyzer.settings = {"analysis_options": {"skip_save": True}}
    assert xrefer_analyzer._should_persist_analysis() is False
    xrefer_analyzer.settings = {"analysis_options": {"skip_save": False}}
    monkeypatch.setenv("XREFER_NO_SAVE", "1")
    assert xrefer_analyzer._should_persist_analysis() is False
