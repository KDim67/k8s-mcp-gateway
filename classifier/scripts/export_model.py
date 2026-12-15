import os
from pathlib import Path

from huggingface_hub import hf_hub_download


def main() -> None:
    repo_id = os.getenv("MODEL_REPO", "Horizon-Labs/prompt-injection-guard-small")
    model_file = os.getenv("MODEL_FILE", "onnx/model_quantized.onnx")
    out_dir = Path(os.getenv("OUT_DIR", "/app/model"))
    out_dir.mkdir(parents=True, exist_ok=True)

    token = None
    secret_path = Path("/run/secrets/hf_token")
    if secret_path.exists():
        token = secret_path.read_text(encoding="utf-8").strip() or None

    downloads = [
        (model_file, "model_quantized.onnx"),
        ("tokenizer.json", "tokenizer.json"),
        ("config.json", "config.json"),
    ]
    for remote_path, local_name in downloads:
        downloaded = hf_hub_download(repo_id=repo_id, filename=remote_path, token=token)
        target = out_dir / local_name
        target.write_bytes(Path(downloaded).read_bytes())

    size = (out_dir / "model_quantized.onnx").stat().st_size
    print(f"[OK] Downloaded {repo_id}/{model_file} ({size} bytes)")


if __name__ == "__main__":
    main()
