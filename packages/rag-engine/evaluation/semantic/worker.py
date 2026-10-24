"""D16-D inference worker: ONE model per process, separately deployable, offline.

Standard library + torch/transformers/numpy/psutil only; no Panasa import, so the same
file can run in its own image. Start-up, in order (any failure exits non-zero):

1. offline: ``HF_HUB_OFFLINE``/``TRANSFORMERS_OFFLINE`` set and every outbound socket
   connection refused (loopback excepted) BEFORE transformers is imported; refusals are
   counted and reported by ``/health`` (expected 0);
2. integrity: every file in the model directory must be in ``models.lock.json`` for this
   model and match its size and hash; any other file (pickle, ONNX, Python ...) refuses
   start-up; safetensors headers are parsed and checked;
3. load: transformers ``from_pretrained`` with ``local_files_only=True``,
   ``trust_remote_code=False``, ``use_safetensors=True``, float32, eval mode.

HTTP (127.0.0.1 only, single-threaded, bounded inputs; request content is never logged):
``GET /health``, ``POST /embed {"texts": [...], "purpose": "query"|"document"}``,
``POST /rerank {"query": "...", "documents": [...]}``.

Usage: python -I worker.py --models <dir> --key <model key> --port <port> [--threads N]
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

LOCK = Path(__file__).resolve().parent / "models.lock.json"
MAX_BODY = 4 * 1024 * 1024
MAX_TEXTS = 128
MAX_CHARS = 8_000
MAX_TOKENS = 512
EMBED_BATCH = 16
RERANK_BATCH = 8
QWEN_QUERY_INSTRUCTION = "Given a web search query, retrieve relevant passages that answer the query"
QWEN_RERANK_PREFIX = (
    "<|im_start|>system\nJudge whether the Document meets the requirements based on the Query "
    'and the Instruct provided. Note that the answer can only be "yes" or "no".<|im_end|>\n'
    "<|im_start|>user\n"
)
QWEN_RERANK_SUFFIX = "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"

# --- 1. offline -----------------------------------------------------------------------

for _name in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_DATASETS_OFFLINE"):
    os.environ[_name] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"
OUTBOUND_REFUSED = 0
_connect = socket.socket.connect


def _loopback(address: Any) -> bool:
    host = address[0] if isinstance(address, tuple) else address
    return host in ("127.0.0.1", "::1", "localhost")


def _guarded_connect(self: socket.socket, address: Any) -> None:
    global OUTBOUND_REFUSED
    if self.family in (socket.AF_INET, socket.AF_INET6) and not _loopback(address):
        OUTBOUND_REFUSED += 1
        raise ConnectionRefusedError("outbound network refused by the evaluation worker")
    _connect(self, address)


socket.socket.connect = _guarded_connect  # type: ignore[method-assign]


# --- 2. integrity ---------------------------------------------------------------------


def _hash(path: Path, kind: str) -> str:
    digest = hashlib.sha256() if kind == "sha256" else hashlib.sha1(usedforsecurity=False)
    if kind == "git_blob_sha1":
        digest.update(f"blob {path.stat().st_size}\0".encode())
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _check_safetensors(path: Path) -> int:
    with path.open("rb") as handle:
        (length,) = struct.unpack("<Q", handle.read(8))
        if not 0 < length < 100_000_000:
            raise SystemExit(f"integrity: implausible safetensors header in {path.name}")
        header = json.loads(handle.read(length))
    size = path.stat().st_size
    allowed = {"F32", "F16", "BF16", "I64", "I32", "U8", "BOOL"}
    for name, info in header.items():
        if name == "__metadata__":
            continue
        start, end = info["data_offsets"]
        if info["dtype"] not in allowed or not 0 <= start <= end <= size - 8 - length:
            raise SystemExit(f"integrity: bad tensor entry {name} in {path.name}")
    return len(header) - int("__metadata__" in header)


def verify(model_dir: Path, spec: dict[str, Any]) -> dict[str, Any]:
    expected = {f["name"]: f for f in spec["files"]}
    present = {
        str(p.relative_to(model_dir)).replace("\\", "/")
        for p in model_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.json"
    }
    if present != set(expected):
        raise SystemExit(f"integrity: file set differs from the lock: {sorted(present ^ set(expected))}")
    tensors = 0
    for name, entry in expected.items():
        path = model_dir / name
        kind = "sha256" if "sha256" in entry else "git_blob_sha1"
        if path.stat().st_size != entry["size"] or _hash(path, kind) != entry[kind]:
            raise SystemExit(f"integrity: {name} does not match the lock")
        if name.endswith(".safetensors"):
            tensors += _check_safetensors(path)
    return {"files": len(expected), "tensors": tensors}


# --- 3. models ------------------------------------------------------------------------


class Engine:
    def __init__(
        self,
        key: str,
        spec: dict[str, Any],
        model_dir: Path,
        device: str = "cpu",
        dtype: str = "float32",
        instruction: str | None = None,
    ) -> None:
        import torch
        from transformers import (
            AutoModel,
            AutoModelForCausalLM,
            AutoModelForSequenceClassification,
            AutoTokenizer,
        )

        self.torch = torch
        self.key = key
        self.role = spec["role"]
        self.device = device
        self.instruction = instruction or QWEN_QUERY_INSTRUCTION
        common = {"local_files_only": True, "trust_remote_code": False}
        self.tokenizer = AutoTokenizer.from_pretrained(model_dir, **common)
        loaded = {"dtype": getattr(torch, dtype), "use_safetensors": True, **common}
        self.kind = key.split("-")[0]
        if self.role == "embedding" and self.kind == "qwen3":
            self.tokenizer.padding_side = "left"
            self.model = AutoModel.from_pretrained(model_dir, **loaded)
        elif self.role == "embedding":
            self.model = AutoModel.from_pretrained(model_dir, **loaded)
        elif self.kind == "qwen3":
            self.tokenizer.padding_side = "left"
            self.model = AutoModelForCausalLM.from_pretrained(model_dir, **loaded)
            ids = json.loads((model_dir / "1_LogitScore/config.json").read_text(encoding="utf-8"))
            self.yes, self.no = ids["true_token_id"], ids["false_token_id"]
            if (
                self.tokenizer.convert_tokens_to_ids("yes") != self.yes
                or self.tokenizer.convert_tokens_to_ids("no") != self.no
            ):
                raise SystemExit("integrity: reranker yes/no token ids do not match")
        else:
            self.model = AutoModelForSequenceClassification.from_pretrained(model_dir, **loaded)
        self.model.to(device)
        self.model.eval()
        self.dimension = (
            int(self.model.config.hidden_size) if self.role == "embedding" else None
        )

    def embed(self, texts: list[str], purpose: str) -> list[list[float]]:
        torch = self.torch
        if self.kind == "qwen3" and purpose == "query":
            texts = [f"Instruct: {QWEN_QUERY_INSTRUCTION}\nQuery:{t}" for t in texts]
        out: list[list[float]] = []
        with torch.inference_mode():
            for i in range(0, len(texts), EMBED_BATCH):
                batch = self.tokenizer(
                    texts[i : i + EMBED_BATCH],
                    padding=True,
                    truncation=True,
                    max_length=MAX_TOKENS,
                    return_tensors="pt",
                ).to(self.device)
                hidden = self.model(**batch).last_hidden_state.float()
                pooled = hidden[:, -1] if self.kind == "qwen3" else hidden[:, 0]
                pooled = torch.nn.functional.normalize(pooled, p=2, dim=1)
                out.extend(pooled.tolist())
        return out

    def rerank(self, query: str, documents: list[str]) -> list[float]:
        torch = self.torch
        scores: list[float] = []
        with torch.inference_mode():
            for i in range(0, len(documents), RERANK_BATCH):
                docs = documents[i : i + RERANK_BATCH]
                if self.kind == "qwen3":
                    texts = [
                        f"{QWEN_RERANK_PREFIX}<Instruct>: {self.instruction}\n"
                        f"<Query>: {query}\n<Document>: {d}{QWEN_RERANK_SUFFIX}"
                        for d in docs
                    ]
                    batch = self.tokenizer(
                        texts,
                        padding=True,
                        truncation=True,
                        max_length=MAX_TOKENS + 128,
                        return_tensors="pt",
                    ).to(self.device)
                    logits = self.model(**batch).logits[:, -1, :].float()
                    pair = torch.stack([logits[:, self.no], logits[:, self.yes]], dim=1)
                    scores.extend(torch.log_softmax(pair, dim=1)[:, 1].exp().tolist())
                else:
                    batch = self.tokenizer(
                        [[query, d] for d in docs],
                        padding=True,
                        truncation=True,
                        max_length=MAX_TOKENS,
                        return_tensors="pt",
                    ).to(self.device)
                    logits = self.model(**batch).logits.view(-1).float()
                    scores.extend(torch.sigmoid(logits).tolist())
        return scores


# --- HTTP -----------------------------------------------------------------------------

STATE: dict[str, Any] = {}


def _texts(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not 0 < len(value) <= MAX_TEXTS
        or not all(isinstance(t, str) and 0 < len(t) <= MAX_CHARS for t in value)
    ):
        raise ValueError("invalid_texts")
    return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:  # never log requests (they carry content)
        return

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path != "/health":
            return self._reply(404, {"error": "not_found"})
        import psutil

        info = psutil.Process().memory_info()
        return self._reply(
            200,
            {
                "status": "ready",
                **STATE["identity"],
                "outbound_refused": OUTBOUND_REFUSED,
                "rss_bytes": info.rss,
                "peak_rss_bytes": getattr(info, "peak_wset", None),
                "cpu_seconds": sum(psutil.Process().cpu_times()[:2]),
            },
        )

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            return self._reply(413, {"error": "body_too_large"})
        try:
            body = json.loads(self.rfile.read(length))
            engine: Engine = STATE["engine"]
            started = time.perf_counter()
            if self.path == "/embed" and engine.role == "embedding":
                if body.get("purpose") not in ("query", "document"):
                    raise ValueError("invalid_purpose")
                result: dict[str, Any] = {"vectors": engine.embed(_texts(body["texts"]), body["purpose"])}
            elif self.path == "/rerank" and engine.role == "reranker":
                query = body.get("query")
                if not isinstance(query, str) or not 0 < len(query) <= MAX_CHARS:
                    raise ValueError("invalid_query")
                result = {"scores": engine.rerank(query, _texts(body["documents"]))}
            else:
                return self._reply(404, {"error": "not_found"})
            result["inference_ms"] = round((time.perf_counter() - started) * 1000, 3)
            return self._reply(200, result)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            return self._reply(400, {"error": str(exc) if isinstance(exc, ValueError) else "invalid_request"})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", required=True, type=Path)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--parent-pid", type=int, default=None)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--dtype", default="float32", choices=["float32", "bfloat16", "float16"])
    parser.add_argument("--instruction", default=None)
    args = parser.parse_args()
    if args.parent_pid:
        import threading

        import psutil

        def watch(pid: int) -> None:
            while psutil.pid_exists(pid):
                time.sleep(2)
            os._exit(3)  # the orchestrator is gone: never linger as an orphan

        threading.Thread(target=watch, args=(args.parent_pid,), daemon=True).start()
    spec = json.loads(LOCK.read_text(encoding="utf-8"))["models"][args.key]
    started = time.perf_counter()
    integrity = verify(args.models / args.key, spec)
    verified = time.perf_counter()
    import torch

    torch.set_num_threads(args.threads)
    torch.manual_seed(0)
    engine = Engine(args.key, spec, args.models / args.key, args.device, args.dtype, args.instruction)
    loaded = time.perf_counter()
    STATE["engine"] = engine
    STATE["identity"] = {
        "key": args.key,
        "repo": spec["repo"],
        "revision": spec["revision"],
        "license": spec["license"],
        "role": spec["role"],
        "dimension": engine.dimension,
        "threads": args.threads,
        "device": args.device,
        "dtype": args.dtype,
        "instruction": args.instruction,
        "verify_ms": round((verified - started) * 1000),
        "load_ms": round((loaded - verified) * 1000),
        "integrity": integrity,
        "torch": torch.__version__,
        "transformers": __import__("transformers").__version__,
    }
    server = HTTPServer(("127.0.0.1", args.port), Handler)
    print(json.dumps({"ready": STATE["identity"]}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
