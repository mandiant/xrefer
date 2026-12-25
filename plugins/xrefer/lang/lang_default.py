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

import idc
import idautils
from typing import *

from xrefer.core.helpers import log
from xrefer.lang.lang_base import LanguageBase


class LangDefault(LanguageBase):
    """
    Default language analyzer when no specific language is detected.
    
    Provides basic analysis capabilities for any binary that doesn't match
    other language-specific analyzers.
    """
    
    def __init__(self, exclude_lib_functions: Optional[bool] = None):
        super().__init__()
        self.id = 'lang_default'
        self._exclude_lib_functions = exclude_lib_functions
        self._process_lib_refs()
        
    def lang_match(self) -> bool:
        """Always matches as fallback."""
        return True

    def _should_exclude_lib_functions(self) -> bool:
        """
        Determine whether IDA-identified library functions should be excluded.

        Checks an explicit constructor override first, then falls back to reading
        XReferSettingsManager safely so missing or uninitialized IDA settings
        never crash default language initialization.
        """
        override = getattr(self, '_exclude_lib_functions', None)
        if override is not None:
            return bool(override)

        try:
            # Lazy import avoids circular imports with core.settings / core.analyzer
            from xrefer.core.settings import XReferSettingsManager
            settings = XReferSettingsManager().load_settings()
            return bool(settings.get("exclude_lib_functions", False))
        except Exception as e:
            log(f"Could not load exclude_lib_functions setting, defaulting to False: {e}")
            return False
    
    def _process_lib_refs(self) -> None:
        """
        Process and store library references for a non-Rust (default) binary.

        Iterates over all functions in the binary, checks if they are library 
        functions, and if so, stores them in self.lib_refs in a raw format:
        
        (function_address, function_name, 1, 'uncategorized')

        Here:
         - function_address: The address of the library function in the binary.
         - function_name: The name of the library function (imported or recognized by IDA).
         - 1: The category number as per the discussed format.
         - 'uncategorized': The fallback category to be used if LLM-based categorization is not applied.
        """
        if self._should_exclude_lib_functions():
            log("Excluding non-language specific library functions from analysis")
            return

        for func_ea in idautils.Functions():
            func_flags = idc.get_func_flags(func_ea)
            if func_flags != -1 and (func_flags & idc.FUNC_LIB) != 0:
                func_name = idc.get_func_name(func_ea)
                # Store the lib ref: address, lib_name, category=1, fallback_category='lib'
                self.lib_refs.append((func_ea, func_name, 1, 'uncategorized'))
    