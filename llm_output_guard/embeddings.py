from __future__ import annotations

import threading
from typing import Optional

_lock = threading.Lock()
_cache: dict[str, object] = {}

# Why the semantic layer is unavailable (None if it is available). Broken
# installs can fail with errors other than ImportError (e.g. a missing DLL),
# and that must not take the whole library down.
SENTENCE_TRANSFORMERS_ERROR: Optional[BaseException] = None

try:
    from sentence_transformers import SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except Exception as e:  # noqa: BLE001
    SENTENCE_TRANSFORMERS_AVAILABLE = False
    SENTENCE_TRANSFORMERS_ERROR = e

def get_embedder(model_name: str) -> Optional["SentenceTransformer"]:
    if not SENTENCE_TRANSFORMERS_AVAILABLE:
        return None
    with _lock:
        if model_name not in _cache:
            _cache[model_name] = SentenceTransformer(model_name, device="cpu")
    return _cache[model_name]
