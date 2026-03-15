#!/usr/bin/env python3
"""
QLoRA Fine-Tuning Script for ENSCP Domain Agents
Uses Unsloth + TRL for 4-bit quantized LoRA training on Phi-4 14B.

Usage:
  python train.py --config configs/firewall_agent.yaml
  python train.py --config configs/soc_l1_agent.yaml --resume-from-checkpoint
"""
import argparse
import os
import yaml
import json
from pathlib import Path
from datetime import datetime

import torch
from datasets import Dataset
from transformers import TrainingArguments
from trl import SFTTrainer

try:
    from unsloth import FastLanguageModel
    UNSLOTH_AVAILABLE = True
except ImportError:
    UNSLOTH_AVAILABLE = False
    print("WARNING: Unsloth not installed. Install with: pip install unsloth")

import mlflow

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR.parent / "synthetic_data" / "data" / "generated"
CHECKPOINT_DIR = BASE_DIR / "checkpoints"
CHECKPOINT_DIR.mkdir(exist_ok=True)


def load_config(config_path: str) -> dict:
    with open(config_path) as f:
        return yaml.safe_load(f)


def load_dataset(data_path: str, split_ratio: float = 0.1) -> tuple:
    """Load Alpaca-format training data and split into train/eval."""
    with open(data_path) as f:
        data = json.load(f)

    split_idx = max(1, int(len(data) * (1 - split_ratio)))
    train_data = data[:split_idx]
    eval_data = data[split_idx:]

    def format_alpaca(examples):
        texts = []
        for inst, inp, out in zip(examples["instruction"], examples["input"], examples["output"]):
            if inp:
                text = f"### Instruction:\n{inst}\n\n### Input:\n{inp}\n\n### Response:\n{out}"
            else:
                text = f"### Instruction:\n{inst}\n\n### Response:\n{out}"
            texts.append(text + "<|endoftext|>")
        return {"text": texts}

    train_ds = Dataset.from_list(train_data).map(format_alpaca, batched=True, remove_columns=["instruction", "input", "output"])
    eval_ds = Dataset.from_list(eval_data).map(format_alpaca, batched=True, remove_columns=["instruction", "input", "output"])

    return train_ds, eval_ds


def train(config: dict, resume: bool = False):
    """Main training loop."""
    domain = config["domain"]
    run_name = f"{domain}-{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    checkpoint_path = CHECKPOINT_DIR / domain

    mlflow.set_tracking_uri(os.environ.get("MLFLOW_TRACKING_URI", "http://localhost:5000"))
    mlflow.set_experiment(f"enscp-{domain}")

    print(f"\n{'='*60}")
    print(f"Training: {domain} agent")
    print(f"Model: {config['base_model']}")
    print(f"LoRA rank: r={config['lora_r']}, alpha={config['lora_alpha']}")
    print(f"{'='*60}\n")

    if not UNSLOTH_AVAILABLE:
        print("Unsloth not available — install dependencies:")
        print("  pip install 'unsloth[colab-new] @ git+https://github.com/unslothai/unsloth.git'")
        print("  pip install --no-deps trl peft accelerate bitsandbytes")
        return

    # Load model with 4-bit quantization
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=config["base_model"],
        max_seq_length=config.get("max_seq_length", 2048),
        dtype=None,  # Auto-detect
        load_in_4bit=True,
    )

    # Apply LoRA
    model = FastLanguageModel.get_peft_model(
        model,
        r=config["lora_r"],
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=config["lora_alpha"],
        lora_dropout=config.get("lora_dropout", 0),
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=42,
    )

    # Load dataset
    data_path = DATA_DIR / f"{domain}_training_data.json"
    if not data_path.exists():
        print(f"ERROR: Training data not found: {data_path}")
        print(f"Run first: python synthetic_data/generator.py --agent {domain}")
        return

    train_ds, eval_ds = load_dataset(str(data_path), split_ratio=config.get("eval_split", 0.1))
    print(f"Train: {len(train_ds)} | Eval: {len(eval_ds)}")

    training_args = TrainingArguments(
        output_dir=str(checkpoint_path),
        num_train_epochs=config.get("epochs", 3),
        per_device_train_batch_size=config.get("batch_size", 2),
        gradient_accumulation_steps=config.get("grad_accum", 4),
        warmup_steps=config.get("warmup_steps", 10),
        learning_rate=config.get("learning_rate", 2e-4),
        fp16=not torch.cuda.is_bf16_supported(),
        bf16=torch.cuda.is_bf16_supported(),
        logging_steps=10,
        evaluation_strategy="steps",
        eval_steps=50,
        save_steps=100,
        save_total_limit=3,
        load_best_model_at_end=True,
        report_to=["mlflow"],
        run_name=run_name,
    )

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=train_ds,
        eval_dataset=eval_ds,
        dataset_text_field="text",
        max_seq_length=config.get("max_seq_length", 2048),
        dataset_num_proc=2,
        args=training_args,
    )

    with mlflow.start_run(run_name=run_name):
        mlflow.log_params({
            "domain": domain,
            "base_model": config["base_model"],
            "lora_r": config["lora_r"],
            "lora_alpha": config["lora_alpha"],
            "epochs": config.get("epochs", 3),
            "train_samples": len(train_ds),
        })

        trainer.train(resume_from_checkpoint=resume)

        # Save LoRA adapter
        adapter_path = checkpoint_path / "final_adapter"
        model.save_pretrained(str(adapter_path))
        tokenizer.save_pretrained(str(adapter_path))
        print(f"\n✓ Adapter saved: {adapter_path}")

        mlflow.log_artifact(str(adapter_path))
        print(f"✓ Logged to MLflow run: {run_name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--resume-from-checkpoint", action="store_true")
    args = parser.parse_args()

    config = load_config(args.config)
    train(config, resume=args.resume_from_checkpoint)


if __name__ == "__main__":
    main()
