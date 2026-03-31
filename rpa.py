import cv2
import numpy as np
import time

# ─────────────────────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────────────────────

ESP32_IP    = "10.233.130.243"
STREAM_URL  = f"http://{ESP32_IP}:81/stream"   # Confirmed working URL

CONFIDENCE_THRESHOLD = 0.5
NMS_THRESHOLD        = 0.4
MIN_DETECTION_HEIGHT = 80

# ─────────────────────────────────────────────────────────────
#  HOG DETECTOR
# ─────────────────────────────────────────────────────────────

class HOGHumanDetector:
    def __init__(self):
        self.hog = cv2.HOGDescriptor()
        self.hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())
        print("[HOG] Detector initialized successfully.")

    def detect(self, frame):
        resized = cv2.resize(frame, (640, 480))
        scale_x = frame.shape[1] / 640
        scale_y = frame.shape[0] / 480

        boxes, weights = self.hog.detectMultiScale(
            resized,
            winStride=(8, 8),
            padding=(4, 4),
            scale=1.05
        )

        detections = []
        for (x, y, w, h), weight in zip(boxes, weights):
            if weight > 0.5 and h > MIN_DETECTION_HEIGHT:
                x = int(x * scale_x)
                y = int(y * scale_y)
                w = int(w * scale_x)
                h = int(h * scale_y)
                detections.append((x, y, w, h, float(weight)))

        return detections

    def draw(self, frame, detections):
        for (x, y, w, h, conf) in detections:
            cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 2)
            cv2.putText(frame, f"Person {conf:.2f}", (x, y - 10),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 0), 2)
        return frame


# ─────────────────────────────────────────────────────────────
#  YOLO DETECTOR
# ─────────────────────────────────────────────────────────────

class YOLOHumanDetector:
    def __init__(self, cfg="yolov4-tiny.cfg",
                       weights="yolov4-tiny.weights",
                       names="coco.names"):
        try:
            self.net = cv2.dnn.readNet(weights, cfg)
            self.net.setPreferableBackend(cv2.dnn.DNN_BACKEND_OPENCV)
            self.net.setPreferableTarget(cv2.dnn.DNN_TARGET_CPU)
            with open(names) as f:
                self.classes = f.read().strip().split("\n")
            layer_names = self.net.getLayerNames()
            self.output_layers = [
                layer_names[i - 1]
                for i in self.net.getUnconnectedOutLayers().flatten()
            ]
            print("[YOLO] YOLOv4-tiny loaded successfully.")
        except Exception as e:
            raise RuntimeError(f"[YOLO] Failed to load model: {e}")

    def detect(self, frame):
        h, w = frame.shape[:2]
        blob = cv2.dnn.blobFromImage(frame, 1/255.0, (416, 416),
                                     swapRB=True, crop=False)
        self.net.setInput(blob)
        outputs = self.net.forward(self.output_layers)

        boxes, confidences = [], []
        for output in outputs:
            for detection in output:
                scores     = detection[5:]
                class_id   = np.argmax(scores)
                confidence = scores[class_id]
                if class_id == 0 and confidence > CONFIDENCE_THRESHOLD:
                    cx, cy, bw, bh = (detection[:4] * [w, h, w, h]).astype(int)
                    boxes.append([cx - bw//2, cy - bh//2, bw, bh])
                    confidences.append(float(confidence))

        indices = cv2.dnn.NMSBoxes(boxes, confidences,
                                   CONFIDENCE_THRESHOLD, NMS_THRESHOLD)
        detections = []
        if len(indices) > 0:
            for i in indices.flatten():
                x, y, bw, bh = boxes[i]
                if bh > MIN_DETECTION_HEIGHT:
                    detections.append((x, y, bw, bh, confidences[i]))
        return detections

    def draw(self, frame, detections):
        for (x, y, w, h, conf) in detections:
            cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 200, 255), 2)
            cv2.putText(frame, f"Person {conf:.0%}", (x, y - 10),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 200, 255), 2)
        return frame


# ─────────────────────────────────────────────────────────────
#  ESP32-CAM CAPTURE  — uses cv2.VideoCapture (handles MJPEG)
# ─────────────────────────────────────────────────────────────

class ESP32CamCapture:
    def __init__(self, url):
        self.url = url
        self.cap = None

    def connect(self):
        print(f"[ESP32] Opening stream: {self.url}")
        self.cap = cv2.VideoCapture(self.url)

        # Give OpenCV up to 5 seconds to connect
        self.cap.set(cv2.CAP_PROP_OPEN_TIMEOUT_MSEC,  5000)
        self.cap.set(cv2.CAP_PROP_READ_TIMEOUT_MSEC,  5000)

        if not self.cap.isOpened():
            print("[ESP32] cv2.VideoCapture could not open the stream.")
            return False

        # Try reading one frame to confirm it's live
        ok, _ = self.cap.read()
        if not ok:
            print("[ESP32] Stream opened but could not read first frame.")
            return False

        print("[ESP32] Connected successfully via cv2.VideoCapture.")
        return True

    def read_frame(self):
        if self.cap is None:
            return None
        ok, frame = self.cap.read()
        return frame if ok else None

    def close(self):
        if self.cap:
            self.cap.release()


# ─────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────

def main():
    print("=" * 55)
    print("  ESP32-CAM Human Detection")
    print("=" * 55)
    print("  Stream URL :", STREAM_URL)
    print("  [H] HOG detector   (no extra files needed)")
    print("  [Y] YOLO detector  (needs model files)")
    print("=" * 55)
    choice = input("Select detector [H/Y]: ").strip().upper()

    # Initialize detector
    if choice == "Y":
        try:
            detector = YOLOHumanDetector()
        except RuntimeError as e:
            print(e)
            print("[Fallback] Using HOG detector instead.")
            detector = HOGHumanDetector()
    else:
        detector = HOGHumanDetector()

    # Connect
    cam = ESP32CamCapture(STREAM_URL)
    if not cam.connect():
        print("\n[ERROR] Could not open stream. Check these:")
        print(f"  1. Open in browser:  {STREAM_URL}")
        print(f"  2. Confirm video plays in the browser")
        print(f"  3. Make sure your PC and ESP32 are on the same WiFi/hotspot")
        return

    print("\n[INFO] Running.  Q = quit   S = snapshot   ESC = quit")

    fps        = 0.0
    frame_cnt  = 0
    t_fps      = time.time()
    reconnects = 0

    while True:
        frame = cam.read_frame()

        if frame is None:
            reconnects += 1
            print(f"[WARN] Frame lost. Reconnecting ({reconnects}/5)...")
            cam.close()
            time.sleep(2)
            if not cam.connect():
                if reconnects >= 5:
                    print("[ERROR] Giving up after 5 failed reconnects.")
                    break
                continue
            reconnects = 0
            continue

        # Detection
        detections = detector.detect(frame)
        frame      = detector.draw(frame, detections)

        # FPS
        frame_cnt += 1
        elapsed = time.time() - t_fps
        if elapsed >= 1.0:
            fps       = frame_cnt / elapsed
            frame_cnt = 0
            t_fps     = time.time()

        # HUD overlay
        count = len(detections)
        cv2.rectangle(frame, (0, 0), (270, 75), (0, 0, 0), -1)
        color = (0, 255, 80) if count == 0 else (0, 100, 255)
        cv2.putText(frame, f"People detected: {count}", (10, 28),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.75, color, 2)
        cv2.putText(frame, f"FPS: {fps:.1f}   IP: {ESP32_IP}", (10, 56),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.5, (180, 180, 180), 1)

        cv2.imshow("ESP32-CAM | Human Detection | Q=Quit S=Snapshot", frame)

        key = cv2.waitKey(1) & 0xFF
        if key in (ord('q'), ord('Q'), 27):
            break
        elif key in (ord('s'), ord('S')):
            fname = f"snapshot_{int(time.time())}.jpg"
            cv2.imwrite(fname, frame)
            print(f"[INFO] Snapshot saved → {fname}")

    cam.close()
    cv2.destroyAllWindows()
    print("[INFO] Stopped.")


if __name__ == "__main__":
    main()