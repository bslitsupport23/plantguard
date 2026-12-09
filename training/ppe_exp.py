"""YOLOX experiment for the PlantGuard PPE model (fine-tune from COCO yolox_s.pth).

Set PG_DATA to the output folder of prepare_dataset.py and PG_CLASSES to the class file.
For the fire model, copy this file to fire_exp.py and point PG_CLASSES at fire_classes.txt.
"""
import os

from yolox.exp import Exp as BaseExp


class Exp(BaseExp):
    def __init__(self):
        super().__init__()
        self.depth, self.width = 0.33, 0.50                     # YOLOX-s
        self.data_dir = os.environ.get("PG_DATA", "datasets/ppe")
        classes = os.environ.get("PG_CLASSES", os.path.join(os.path.dirname(__file__), "ppe_classes.txt"))
        with open(classes, encoding="utf-8") as f:
            self.class_names = [c.strip() for c in f if c.strip()]
        self.num_classes = len(self.class_names)
        self.train_ann = "instances_train2017.json"
        self.val_ann = "instances_val2017.json"
        self.max_epoch = 80
        self.no_aug_epochs = 10
        self.warmup_epochs = 3
        self.basic_lr_per_img = 0.01 / 64.0
        self.input_size = self.test_size = (640, 640)
        self.mosaic_prob, self.mixup_prob, self.hsv_prob, self.flip_prob = 1.0, 0.5, 1.0, 0.5
        self.eval_interval = 5
        self.exp_name = os.path.splitext(os.path.basename(__file__))[0]
