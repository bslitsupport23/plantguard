"""ONNX inference runtime (onnxruntime, MIT licence) - everything on this PC.

Execution provider is picked automatically:
    DirectML (any DirectX 12 GPU: NVIDIA / AMD / Intel)  ->  CPU
`inference_device` = gpu | cpu forces one.

Models are listed in models/manifest.json and every file must match the
SHA-256 recorded at build time in models/MODELS-SHA256.txt - a swapped or
corrupted model is refused instead of silently producing wrong alarms.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import cv2
import numpy as np

from ..paths import MODEL_DIRS
from ..security import crypto

log = logging.getLogger(__name__)

COCO = ["person", "bicycle", "car", "motorcycle", "airplane", "bus", "train", "truck", "boat",
        "traffic light", "fire hydrant", "stop sign", "parking meter", "bench", "bird", "cat", "dog",
        "horse", "sheep", "cow", "elephant", "bear", "zebra", "giraffe", "backpack", "umbrella",
        "handbag", "tie", "suitcase", "frisbee", "skis", "snowboard", "sports ball", "kite",
        "baseball bat", "baseball glove", "skateboard", "surfboard", "tennis racket", "bottle",
        "wine glass", "cup", "fork", "knife", "spoon", "bowl", "banana", "apple", "sandwich", "orange",
        "broccoli", "carrot", "hot dog", "pizza", "donut", "cake", "chair", "couch", "potted plant",
        "bed", "dining table", "toilet", "tv", "laptop", "mouse", "remote", "keyboard", "cell phone",
        "microwave", "oven", "toaster", "sink", "refrigerator", "book", "clock", "vase", "scissors",
        "teddy bear", "hair drier", "toothbrush"]


def _ort():
    import onnxruntime as ort  # imported lazily: big DLLs, and tests can run without it
    ort.set_default_logger_severity(3)
    try:                       # Windows builds emit ETW telemetry events - keep everything on this PC
        ort.disable_telemetry_events()
    except Exception:
        pass
    return ort


def providers(device: str = "auto") -> list[str]:
    try:
        avail = _ort().get_available_providers()
    except Exception:
        return []
    gpu = [p for p in ("CUDAExecutionProvider", "DmlExecutionProvider") if p in avail]
    if device == "cpu" or not gpu:
        return ["CPUExecutionProvider"]
    return gpu[:1] + ["CPUExecutionProvider"]


def find_model_dir() -> Path | None:
    for d in MODEL_DIRS:
        if (d / "manifest.json").exists():
            return d
    return None


def _inside(d: Path, rel: str) -> Path | None:
    """`rel` as a plain file name / sub path inside d - no '..', no absolute or UNC path."""
    rel = str(rel).replace("\\", "/")
    if not rel or rel.startswith("/") or ":" in rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    p = (d / rel).resolve()
    try:
        p.relative_to(d.resolve())
    except ValueError:
        return None
    return p


def verified_model_file(pattern: str) -> Path | None:
    """First bundled file matching `pattern` whose SHA-256 is in MODELS-SHA256.txt (e.g. the YuNet face
    model used for export blurring). None when nothing verified exists - callers fall back."""
    for d in MODEL_DIRS:
        if not d.exists():
            continue
        hashes = _hashes(d)
        for p in sorted(d.glob(pattern)):
            want = hashes.get(p.name)
            if want and crypto.file_sha256(p) == want:
                return p
            log.error("model file %s has no matching recorded hash - refused", p.name)
    return None


def _hashes(d: Path) -> dict[str, str]:
    out = {}
    f = d / "MODELS-SHA256.txt"
    if f.exists():
        for line in f.read_text(encoding="ascii", errors="ignore").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                out[parts[-1].replace("\\", "/")] = parts[0].lower()
    return out


class ModelInfo:
    def __init__(self, name: str, spec: dict, path: Path):
        self.name, self.spec, self.path = name, spec, path
        self.arch = spec.get("arch", "yolox")
        self.classes: list[str] = COCO if spec.get("classes") == "coco" else list(spec.get("classes", []))
        self.input = int(spec.get("input", 640))
        self.decoded = bool(spec.get("decoded", False))
        self.licence = spec.get("licence", "")


class Registry:
    """Discovers, verifies and loads the bundled models."""

    def __init__(self, device: str = "auto"):
        self.device = device
        self.dir = find_model_dir()
        self.models: dict[str, ModelInfo] = {}
        self.problems: list[str] = []
        self.providers = providers(device)
        if self.dir is None:
            self.problems.append("No models folder found - AI detection is limited to the basic "
                                 "(colour / motion) analytics.")
            return
        hashes = _hashes(self.dir)
        mpath = self.dir / "manifest.json"
        # the manifest decides which file is loaded as what - it must itself be in the hash list
        if not hashes.get("manifest.json") or crypto.file_sha256(mpath) != hashes["manifest.json"]:
            self.problems.append("manifest.json is missing from MODELS-SHA256.txt or was modified - "
                                 "all models refused")
            return
        try:
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            self.problems.append(f"manifest.json unreadable: {e}")
            return
        for name, spec in manifest.get("models", {}).items():
            p = _inside(self.dir, spec.get("file", ""))
            if p is None:
                self.problems.append(f"{name}: unsafe file path in manifest - refused")
                continue
            if not p.exists():
                continue
            want = hashes.get(spec["file"].replace("\\", "/"))
            if not want:
                self.problems.append(f"{name}: no recorded hash - refused")
                continue
            if crypto.file_sha256(p) != want:
                self.problems.append(f"{name}: file was modified (hash mismatch) - refused")
                log.error("model %s hash mismatch - refused", name)
                continue
            self.models[name] = ModelInfo(name, spec, p)
        log.info("models: %s | providers: %s", ", ".join(self.models) or "none", self.providers)

    def has(self, name: str) -> bool:
        return name in self.models

    def session(self, name: str):
        info = self.models[name]
        ort = _ort()
        so = ort.SessionOptions()
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = max(1, min(4, (os.cpu_count() or 4) // 2))
        so.log_severity_level = 3
        if "DmlExecutionProvider" in self.providers:      # DirectML requirements
            so.enable_mem_pattern = False
            so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        try:
            return ort.InferenceSession(str(info.path), sess_options=so, providers=self.providers)
        except Exception as e:
            log.warning("%s on %s failed (%s) - falling back to CPU", name, self.providers[0], e)
            return ort.InferenceSession(str(info.path), sess_options=so, providers=["CPUExecutionProvider"])


# ====================================================================== YOLOX

def letterbox(img: np.ndarray, size: int) -> tuple[np.ndarray, float]:
    """YOLOX preprocessing: keep aspect, pad bottom/right with 114."""
    h, w = img.shape[:2]
    r = min(size / h, size / w)
    nh, nw = int(round(h * r)), int(round(w * r))
    out = np.full((size, size, 3), 114, dtype=np.uint8)
    out[:nh, :nw] = cv2.resize(img, (nw, nh), interpolation=cv2.INTER_LINEAR)
    return out, r


def _grids(size: int, strides=(8, 16, 32)):
    grids, exp = [], []
    for s in strides:
        n = size // s
        xv, yv = np.meshgrid(np.arange(n), np.arange(n))
        grids.append(np.stack((xv, yv), 2).reshape(-1, 2))
        exp.append(np.full((n * n, 1), s))
    return np.concatenate(grids, 0).astype(np.float32), np.concatenate(exp, 0).astype(np.float32)


def nms(boxes: np.ndarray, scores: np.ndarray, classes: np.ndarray, iou_thr: float = 0.45) -> list[int]:
    """Class-aware NMS (boxes offset by class so classes never suppress each other)."""
    if len(boxes) == 0:
        return []
    off = classes.astype(np.float32)[:, None] * 8192.0
    b = boxes + off
    xywh = np.stack([b[:, 0], b[:, 1], b[:, 2] - b[:, 0], b[:, 3] - b[:, 1]], 1)
    idx = cv2.dnn.NMSBoxes(xywh.tolist(), scores.tolist(), 0.0, iou_thr)
    return [int(i) for i in np.array(idx).reshape(-1)]


class YoloxDetector:
    """Any YOLOX ONNX export (COCO base model or a fine-tuned PPE / fire model)."""

    def __init__(self, registry: Registry, name: str):
        self.info = registry.models[name]
        self.sess = registry.session(name)
        self.inp = self.sess.get_inputs()[0].name
        self.size = self.info.input
        self.grids, self.strides = _grids(self.size)
        self.classes = self.info.classes
        self.ms = 0.0

    def __call__(self, bgr: np.ndarray, conf: float = 0.3, wanted: set[str] | None = None) -> list[tuple]:
        """-> [(box(x1,y1,x2,y2), score, class_name)] in original-frame pixels."""
        import time
        t0 = time.perf_counter()
        img, r = letterbox(bgr, self.size)
        if self.info.spec.get("rgb"):
            img = img[:, :, ::-1]
        blob = img.transpose(2, 0, 1)[None].astype(np.float32)
        if self.info.spec.get("legacy_norm"):          # models trained with YOLOX < 0.2 preprocessing
            blob = (blob / 255.0 - np.array([0.485, 0.456, 0.406], np.float32)[None, :, None, None]) \
                / np.array([0.229, 0.224, 0.225], np.float32)[None, :, None, None]
        blob = np.ascontiguousarray(blob, dtype=np.float32)
        out = self.sess.run(None, {self.inp: blob})[0][0]
        if not self.info.decoded:
            out = out.copy()
            out[:, :2] = (out[:, :2] + self.grids) * self.strides
            out[:, 2:4] = np.exp(out[:, 2:4]) * self.strides
        cls_scores = out[:, 5:] * out[:, 4:5]
        cls_ids = cls_scores.argmax(1)
        scores = cls_scores[np.arange(len(cls_ids)), cls_ids]
        keep = scores >= conf
        if wanted is not None:
            wanted_ids = {i for i, c in enumerate(self.classes) if c in wanted}
            keep &= np.isin(cls_ids, list(wanted_ids))
        if not keep.any():
            self.ms = (time.perf_counter() - t0) * 1000
            return []
        o, s, c = out[keep], scores[keep], cls_ids[keep]
        boxes = np.stack([o[:, 0] - o[:, 2] / 2, o[:, 1] - o[:, 3] / 2,
                          o[:, 0] + o[:, 2] / 2, o[:, 1] + o[:, 3] / 2], 1) / r
        h, w = bgr.shape[:2]
        boxes[:, [0, 2]] = boxes[:, [0, 2]].clip(0, w - 1)
        boxes[:, [1, 3]] = boxes[:, [1, 3]].clip(0, h - 1)
        res = [(tuple(float(v) for v in boxes[i]), float(s[i]),
                self.classes[int(c[i])] if int(c[i]) < len(self.classes) else str(int(c[i])))
               for i in nms(boxes, s, c)]
        self.ms = (time.perf_counter() - t0) * 1000
        return res


# ====================================================================== RTMPose

KP = {n: i for i, n in enumerate(
    ["nose", "l_eye", "r_eye", "l_ear", "r_ear", "l_shoulder", "r_shoulder", "l_elbow", "r_elbow",
     "l_wrist", "r_wrist", "l_hip", "r_hip", "l_knee", "r_knee", "l_ankle", "r_ankle"])}


class PoseEstimator:
    """RTMPose (SimCC head, 17 COCO keypoints, Apache-2.0) on person boxes."""

    MEAN = np.array([123.675, 116.28, 103.53], dtype=np.float32)
    STD = np.array([58.395, 57.12, 57.375], dtype=np.float32)

    def __init__(self, registry: Registry, name: str = "pose"):
        self.info = registry.models[name]
        self.sess = registry.session(name)
        i = self.sess.get_inputs()[0]
        self.inp = i.name
        shp = i.shape
        self.h = int(shp[2]) if isinstance(shp[2], int) else 256
        self.w = int(shp[3]) if isinstance(shp[3], int) else 192
        self.split = float(self.info.spec.get("simcc_split", 2.0))

    def __call__(self, bgr: np.ndarray, box) -> np.ndarray:
        """-> (17, 3) array of x, y, score in frame pixels."""
        x1, y1, x2, y2 = box
        cx, cy = (x1 + x2) / 2, (y1 + y2) / 2
        bw, bh = (x2 - x1) * 1.25, (y2 - y1) * 1.25
        aspect = self.w / self.h
        if bw > bh * aspect:
            bh = bw / aspect
        else:
            bw = bh * aspect
        sx, sy = self.w / bw, self.h / bh
        m = np.array([[sx, 0, -(cx - bw / 2) * sx], [0, sy, -(cy - bh / 2) * sy]], dtype=np.float32)
        crop = cv2.warpAffine(bgr, m, (self.w, self.h), flags=cv2.INTER_LINEAR)
        rgb = cv2.cvtColor(crop, cv2.COLOR_BGR2RGB).astype(np.float32)
        blob = np.ascontiguousarray(((rgb - self.MEAN) / self.STD).transpose(2, 0, 1)[None], dtype=np.float32)
        sx_out, sy_out = self.sess.run(None, {self.inp: blob})[:2]
        sx_out, sy_out = sx_out[0], sy_out[0]
        xs = sx_out.argmax(1) / self.split
        ys = sy_out.argmax(1) / self.split
        score = np.minimum(sx_out.max(1), sy_out.max(1))
        kx = xs / sx + (cx - bw / 2)
        ky = ys / sy + (cy - bh / 2)
        return np.stack([kx, ky, score], 1).astype(np.float32)
