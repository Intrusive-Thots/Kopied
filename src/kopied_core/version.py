"""Single source of truth for Kopied Desktop Edition versioning."""

from __future__ import annotations

APP_NAME = "Kopied"
CAPTURE_EXE_NAME = "KopiedCapture.exe"
GUI_EXE_NAME = "Kopied.exe"
__version__ = "4.1.0"
VERSION_TUPLE = (4, 1, 0, 0)

# Local session-scoped mutex names (never Global\ — standard users lack SeCreateGlobalPrivilege)
CAPTURE_MUTEX_NAME = r"Local\Kopied_Capture_Singleton"
GUI_MUTEX_NAME = r"Local\Kopied_GUI_SingleInstance"

# Private clipboard markers
CLIP_EXCL_MONITOR = "ExcludeClipboardContentFromMonitorProcessing"
CLIP_CAN_HISTORY = "CanIncludeInClipboardHistory"
CLIP_CAN_CLOUD = "CanUploadToCloudClipboard"
CLIP_KOPIED_INTERNAL = "KopiedInternalCopy"
