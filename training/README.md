# Training plant-specific models (offline)

PlantGuard ships with:

| Model | Status | Licence |
|---|---|---|
| People / vehicles / phones / bags (YOLOX-s, COCO) | bundled automatically | Apache-2.0 |
| Body pose (RTMPose-m) | bundled automatically | Apache-2.0 |
| **PPE** (helmet, vest, goggles, gloves, suit, harness …) | **you train it** (until then, helmet and vest use colour analysis) | Apache-2.0 (YOLOX) |
| **Fire / smoke** | **you train it** (until then, colour and flicker analysis) | Apache-2.0 (YOLOX) |

The training is done once, on any PC with an NVIDIA GPU (a gaming laptop is enough). It does not need to be the PlantGuard PC, and it
never has to be online after the tools are installed. Ultralytics / YOLOv5-v8-v11 are **not** used: they are AGPL.

## 1. Collect images

* PlantGuard → **Settings → Retraining → Export retraining frames** (false alarms and missed events).
* Add frames from your own cameras: replay recorded footage in PlantGuard (Settings → Source = video file)
  and press **Missed event**, or extract every 2nd second with ffmpeg.
* Aim for 1 500–3 000 images per camera type, covering day and night shifts, dust, glare, aluminised suits, welders,
  and people far from and near the camera.
* Optional public datasets: check every dataset's licence before use (several PPE sets are CC BY-NC, so they cannot be
  used commercially).

## 2. Label

Use a labelling tool that runs **locally**, such as CVAT or Label Studio in Docker on the training PC. Use the PlantGuard class names:

```
PPE model : helmet, no_helmet, vest, no_vest, goggles, face_shield, gloves, no_gloves, mask,
            ear_protection, fire_suit, harness, safety_shoes, person
Fire model: fire, smoke
```

Label negatives too (`no_helmet` = a bare head, `no_vest` = the torso without a vest). Negatives make the alarms much more precise.
Export in **YOLO txt** format.

## 3. Convert and train

```
pip install yolox==0.3.0 torch torchvision onnx onnxsim     # once, on the training PC
python training/prepare_dataset.py --yolo-dir D:/labels/ppe --classes training/ppe_classes.txt --out D:/datasets/ppe
python -m yolox.tools.train -f training/ppe_exp.py -d 1 -b 16 --fp16 -c yolox_s.pth
python -m yolox.tools.export_onnx -f training/ppe_exp.py -c YOLOX_outputs/ppe_exp/best_ckpt.pth --output-name ppe.onnx
python training/make_model_json.py --name ppe --classes training/ppe_classes.txt
```

`yolox_s.pth` is the COCO checkpoint from the YOLOX GitHub release (Apache-2.0).

## 4. Ship it

Copy `ppe.onnx` and `ppe.json` (or `fire.onnx` and `fire.json`) into `custom_models/` in this repository and push. The build
server bundles them, records their SHA-256 hashes, and the app switches from "basic" to "AI model" automatically.

Repeat steps 1–4 every few months with the newest false-alarm and missed-event frames.
