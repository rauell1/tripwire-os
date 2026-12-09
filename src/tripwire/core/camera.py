"""Explicitly opt-in webcam capture adapter with no UI/indicator suppression."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(slots=True)
class CaptureResult:
    """Outcome returned to the event record; errors never suppress the event."""

    success: bool
    status: str
    path: str | None = None
    message: str | None = None


class CameraCapture:
    """Capture a single JPEG through OpenCV when configured by the owner."""

    def capture(
        self,
        destination: str | Path,
        device_index: int = 0,
        writer: Callable[[Path, bytes], None] | None = None,
        warmup_frames: int = 4,
    ) -> CaptureResult:
        """Take one still without disabling OS indicators or privacy permissions.

        A caller-supplied writer lets evidence storage re-verify and bind writes
        to the already mounted external volume. The default is intended for
        explicit standalone tests and still uses exclusive file creation.
        """
        path = Path(destination)
        capture = None
        try:
            try:
                import cv2  # type: ignore[import-not-found]
            except ImportError:
                return CaptureResult(False, "camera_dependency_missing", message="Install the optional `camera` extra (OpenCV).")
            capture = cv2.VideoCapture(device_index)
            if not capture.isOpened():
                return CaptureResult(False, "camera_unavailable", message="Camera could not be opened; check permissions, privacy switch, and session state.")
            # Discard initial warm-up frames so auto-exposure and focus settle.
            for _ in range(max(0, int(warmup_frames))):
                capture.read()
            ok, frame = capture.read()
            if not ok or frame is None:
                return CaptureResult(False, "camera_read_failed", message="Camera opened but did not provide a frame.")
            encoded_ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 90])
            if not encoded_ok:
                return CaptureResult(False, "capture_encode_failed", message="OpenCV could not encode a JPEG frame.")
            payload = encoded.tobytes()
            if writer:
                writer(path, payload)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
            return CaptureResult(True, "captured", path=str(path))
        except OSError as exc:
            return CaptureResult(False, "capture_write_failed", message=f"Evidence storage write failed: {exc}")
        except Exception as exc:  # Camera drivers are platform-dependent; fail closed and keep the event.
            return CaptureResult(False, "camera_error", message=f"Camera capture failed: {exc}")
        finally:
            if capture is not None:
                try:
                    capture.release()
                except Exception:
                    pass
