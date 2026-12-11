"""Build-server only: download / collect the offline models that get bundled
into PlantGuard.exe. The app itself never downloads anything.

Bundled (permissive licences only - no AGPL):
    models/detector.onnx   YOLOX-s, COCO (Apache-2.0)          people, vehicles, phones, bags
    models/pose.onnx       RTMPose-m body7, 17 keypoints (Apache-2.0)
    models/face_detection_yunet_2023mar.onnx  (MIT, OpenCV Zoo) face blur in exports
    models/ppe.onnx        OPTIONAL - your fine-tuned YOLOX PPE model   (custom_models/ppe.onnx + ppe.json)
    models/fire.onnx       OPTIONAL - your fine-tuned YOLOX fire/smoke  (custom_models/fire.onnx + fire.json)
    models/manifest.json   what each file is, classes, input size
    models/MODELS-SHA256.txt  hashes - the app refuses any model that does not match

Output is ASCII only (the Windows build console is not UTF-8).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS = ROOT / "models"
CUSTOM = ROOT / "custom_models"

YOLOX_URLS = ["https://github.com/Megvii-BaseDetection/YOLOX/releases/download/0.1.1rc0/yolox_s.onnx"]
RTMPOSE_URLS = ["https://download.openmmlab.com/mmpose/v1/projects/rtmposev1/onnx_sdk/"
                "rtmpose-m_simcc-body7_pt-body7_420e-256x192-e48f03d0_20230504.zip"]
# pinned to a commit: a branch can move, a commit cannot (and git verifies its content by hash)
YUNET_URL = ("https://github.com/opencv/opencv_zoo/raw/f12e12798e8314f7c074a6656816c048dcc95b7a/models/"
             "face_detection_yunet/"
             "face_detection_yunet_2023mar.onnx")

# SHA-256 of the exact files that were reviewed. A download that does not match is rejected, so a
# compromised mirror / release asset cannot slip a different model into the exe. Update deliberately.
PINNED = {
    YOLOX_URLS[0]: "c5c2d13e59ae883e6af3b45daea64af4833a4951c92d116ec270d9ddbe998063",
    RTMPOSE_URLS[0]: "f7fbb6c5c11a1bb70f3d445e4ddec5d144ea89ad5649c081ef976f9b24a0b741",   # the .zip
}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def download(url: str, min_size: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "build-script"})
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read()
    if len(data) < min_size:
        raise ValueError(f"unexpected size {len(data)} (LFS pointer or error page?)")
    want = PINNED.get(url)
    got = hashlib.sha256(data).hexdigest()
    if want and got != want:
        raise ValueError(f"SHA-256 mismatch: got {got}, pinned {want} - refusing the file")
    print(f"[download] {url.rsplit('/', 1)[-1]} sha256 {got}" + (" (pinned, OK)" if want else ""))
    return data


def _check_onnx(path: Path, n_outputs: int | None = None):
    import onnxruntime as ort
    s = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    outs = s.get_outputs()
    if n_outputs is not None and len(outs) < n_outputs:
        raise ValueError(f"expected {n_outputs} outputs, got {len(outs)}")
    return s


def fetch_detector(manifest: dict) -> bool:
    dest = MODELS / "detector.onnx"
    for url in YOLOX_URLS:
        try:
            dest.write_bytes(download(url, 5_000_000))
            import numpy as np
            s = _check_onnx(dest)
            out = s.run(None, {s.get_inputs()[0].name: np.zeros((1, 3, 640, 640), np.float32)})[0]
            if out.shape[-1] != 85:
                raise ValueError(f"unexpected output shape {out.shape}")
            manifest["detector"] = {"file": "detector.onnx", "arch": "yolox", "input": 640, "classes": "coco",
                                    "decoded": False, "title": "YOLOX-s COCO", "licence": "Apache-2.0",
                                    "source": url}
            print("[detector] OK yolox_s")
            return True
        except Exception as e:
            print(f"[detector] {url} failed: {e}")
    if dest.exists():
        dest.unlink()
    print("[detector] skipped - the app will use the OpenCV HOG people detector")
    return False


def fetch_pose(manifest: dict) -> bool:
    dest = MODELS / "pose.onnx"
    for url in RTMPOSE_URLS:
        try:
            z = zipfile.ZipFile(io.BytesIO(download(url, 5_000_000)))
            name = next(n for n in z.namelist() if n.endswith("end2end.onnx"))
            dest.write_bytes(z.read(name))
            _check_onnx(dest, 2)
            manifest["pose"] = {"file": "pose.onnx", "arch": "rtmpose", "input": 256, "simcc_split": 2.0,
                                "title": "RTMPose-m body7", "licence": "Apache-2.0", "source": url}
            print("[pose] OK rtmpose-m")
            return True
        except Exception as e:
            print(f"[pose] {url} failed: {e}")
    if dest.exists():
        dest.unlink()
    print("[pose] skipped - man-down falls back to box shape; SOS / phone / smoking gestures disabled")
    return False


def fetch_yunet() -> bool:
    dest = MODELS / "face_detection_yunet_2023mar.onnx"
    try:
        dest.write_bytes(download(YUNET_URL, 100_000))
        import cv2
        cv2.FaceDetectorYN.create(str(dest), "", (320, 320))
        print("[yunet] OK")
        return True
    except Exception as e:
        print(f"[yunet] skipped ({e}); exports use the Haar face detector for blurring")
        if dest.exists():
            dest.unlink()
        return False


def collect_custom(manifest: dict):
    """Fine-tuned models produced with training/ (offline). Each needs <name>.onnx + <name>.json."""
    for name in ("ppe", "fire", "detector"):
        onnx, meta = CUSTOM / f"{name}.onnx", CUSTOM / f"{name}.json"
        if not (onnx.exists() and meta.exists()):
            continue
        try:
            spec = json.loads(meta.read_text(encoding="utf-8"))
            if spec.get("arch", "yolox") != "yolox" or not spec.get("classes"):
                raise ValueError("json must contain arch=yolox and a classes list")
            lic = str(spec.get("licence", "")).upper()
            if "AGPL" in lic or "GPL" in lic.replace("LGPL", ""):
                raise ValueError(f"licence {lic} not allowed")
            tmp = MODELS / f"{name}.onnx.new"      # check a copy - a rejected file must not replace a good one
            shutil.copyfile(onnx, tmp)
            try:
                _check_onnx(tmp)
            except Exception:
                tmp.unlink(missing_ok=True)
                raise
            os.replace(tmp, MODELS / f"{name}.onnx")
            spec["file"] = f"{name}.onnx"
            manifest[name] = spec
            print(f"[{name}] OK custom model, {len(spec['classes'])} classes")
        except Exception as e:
            print(f"[{name}] custom model rejected: {e}")


def main() -> int:
    MODELS.mkdir(exist_ok=True)
    manifest: dict = {}
    ok_det = fetch_detector(manifest)
    ok_pose = fetch_pose(manifest)
    fetch_yunet()
    collect_custom(manifest)
    if os.environ.get("GITHUB_REF", "").startswith("refs/tags/") and not (ok_det and ok_pose):
        # a release must never silently ship without its core models (or with a rejected download)
        print("[models] release build is missing the detector or pose model - failing")
        return 1
    (MODELS / "manifest.json").write_text(json.dumps({"format": 1, "models": manifest}, indent=2),
                                          encoding="utf-8")
    lines = [f"{sha256(p)}  {p.relative_to(MODELS).as_posix()}" for p in sorted(MODELS.rglob("*"))
             if p.is_file() and p.name != "MODELS-SHA256.txt"]
    (MODELS / "MODELS-SHA256.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
    print("[models] " + ", ".join(manifest) if manifest else "[models] none (basic analytics only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
