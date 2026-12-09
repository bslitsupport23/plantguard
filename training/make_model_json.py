"""Write the <name>.json that tells PlantGuard what a custom YOLOX model detects.

    python training/make_model_json.py --name ppe --classes training/ppe_classes.txt
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, choices=["ppe", "fire", "detector"])
    ap.add_argument("--classes", required=True)
    ap.add_argument("--input", type=int, default=640)
    ap.add_argument("--out", default="custom_models")
    a = ap.parse_args()
    classes = [c.strip() for c in Path(a.classes).read_text(encoding="utf-8").splitlines() if c.strip()]
    spec = {"arch": "yolox", "input": a.input, "classes": classes, "decoded": False,
            "title": f"PlantGuard {a.name} (YOLOX fine-tuned)", "licence": "Apache-2.0"}
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / f"{a.name}.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
    print(f"wrote {out / (a.name + '.json')} with {len(classes)} classes")


if __name__ == "__main__":
    main()
