import json
import math
import os
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


class PromptClassifier:
    def __init__(
        self,
        model_dir: Path,
        threshold: float = 0.85,
        max_length: int = 256,
        intra_op_threads: int = 2,
    ) -> None:
        self.model_dir = model_dir
        self.threshold = threshold
        self.max_length = max_length

        tokenizer_path = model_dir / "tokenizer.json"
        config_path = model_dir / "config.json"
        model_path = model_dir / "model_quantized.onnx"
        if not model_path.exists():
            model_path = model_dir / "model.onnx"

        self.tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self.tokenizer.enable_truncation(max_length=max_length)

        with config_path.open("r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        self.injection_index = _resolve_injection_index(cfg.get("id2label", {}))

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = intra_op_threads
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self.session = ort.InferenceSession(
            str(model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}

        # Run a single warmup pass so ONNX thread pools initialize before readiness passes.
        self.score("warmup benign support ticket")

    def score(self, text: str) -> float:
        encoded = self.tokenizer.encode(text)
        input_ids = np.array([encoded.ids], dtype=np.int64)
        attention_mask = np.array([encoded.attention_mask], dtype=np.int64)

        feeds: dict[str, Any] = {}
        if "input_ids" in self.input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in self.input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in self.input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        logits = self.session.run(None, feeds)[0][0]
        probs = _softmax(logits)
        return float(probs[self.injection_index])


def _resolve_injection_index(id2label: dict[str, str]) -> int:
    for idx_str, label in id2label.items():
        upper = str(label).upper()
        if any(tag in upper for tag in ("INJECTION", "MALICIOUS", "JAILBREAK", "UNSAFE")):
            return int(idx_str)
    return 1


def _softmax(logits: Any) -> list[float]:
    values = [float(x) for x in logits]
    peak = max(values)
    exps = [math.exp(v - peak) for v in values]
    total = sum(exps)
    return [e / total for e in exps]


def load_from_env() -> PromptClassifier:
    model_dir = Path(os.getenv("MODEL_DIR", "/app/model"))
    threshold = float(os.getenv("INJECTION_THRESHOLD", "0.85"))
    max_length = int(os.getenv("MAX_TOKENS", "256"))
    threads = int(os.getenv("ONNX_THREADS", "2"))
    return PromptClassifier(
        model_dir=model_dir,
        threshold=threshold,
        max_length=max_length,
        intra_op_threads=threads,
    )
