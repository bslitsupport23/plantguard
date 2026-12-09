"""Convert a YOLO-txt labelled folder into the COCO layout YOLOX trains on.

    images/*.jpg + labels/*.txt  (class cx cy w h, normalised)
 -> out/train2017/, out/val2017/, out/annotations/instances_{train,val}2017.json

Runs offline. Usage:
    python training/prepare_dataset.py --yolo-dir D:/labels/ppe --classes training/ppe_classes.txt --out D:/datasets/ppe
"""
from __future__ import annotations

import argparse
import json
import random
import shutil
from pathlib import Path

import cv2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--yolo-dir", required=True, help="folder with images/ and labels/")
    ap.add_argument("--classes", required=True, help="text file, one class name per line (label order)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--val", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    src, out = Path(a.yolo_dir), Path(a.out)
    names = [n.strip() for n in Path(a.classes).read_text(encoding="utf-8").splitlines() if n.strip()]
    imgs = sorted(p for p in (src / "images").rglob("*") if p.suffix.lower() in (".jpg", ".jpeg", ".png"))
    random.Random(a.seed).shuffle(imgs)
    n_val = max(1, int(len(imgs) * a.val))
    splits = {"val2017": imgs[:n_val], "train2017": imgs[n_val:]}
    (out / "annotations").mkdir(parents=True, exist_ok=True)
    cats = [{"id": i + 1, "name": n} for i, n in enumerate(names)]
    for split, files in splits.items():
        (out / split).mkdir(parents=True, exist_ok=True)
        images, anns = [], []
        aid = 1
        for iid, p in enumerate(files, 1):
            img = cv2.imread(str(p))
            if img is None:
                continue
            h, w = img.shape[:2]
            dst = out / split / f"{iid:07d}{p.suffix.lower()}"
            shutil.copyfile(p, dst)
            images.append({"id": iid, "file_name": dst.name, "width": w, "height": h})
            lab = src / "labels" / (p.stem + ".txt")
            if not lab.exists():
                continue
            for line in lab.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                c, cx, cy, bw, bh = int(parts[0]), *map(float, parts[1:5])
                if not 0 <= c < len(names):
                    continue
                x, y = (cx - bw / 2) * w, (cy - bh / 2) * h
                anns.append({"id": aid, "image_id": iid, "category_id": c + 1, "bbox": [x, y, bw * w, bh * h],
                             "area": bw * w * bh * h, "iscrowd": 0})
                aid += 1
        (out / "annotations" / f"instances_{split}.json").write_text(
            json.dumps({"images": images, "annotations": anns, "categories": cats}), encoding="utf-8")
        print(f"{split}: {len(images)} images, {len(anns)} boxes")


if __name__ == "__main__":
    main()
