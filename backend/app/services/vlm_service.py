"""In-memory screenshot validation and actual vision-language assessment."""

from __future__ import annotations

import os
import warnings
from io import BytesIO
from pathlib import Path
from typing import Any, Callable

from werkzeug.datastructures import FileStorage

from ..utils.validators import RequestValidationError
from .openai_provider import AIProviderError
from .provider_errors import provider_request_error


# Default leaves room for multipart overhead under Vercel's 4.5 MB function limit.
MAX_SCREENSHOT_BYTES = 4_200_000
MAX_IMAGE_PIXELS = 20_000_000
SUPPORTED_IMAGES = {
    ".jpg": ("image/jpeg", "JPEG"),
    ".jpeg": ("image/jpeg", "JPEG"),
    ".png": ("image/png", "PNG"),
    ".webp": ("image/webp", "WEBP"),
}


def validate_screenshot_upload(
    upload: FileStorage,
    max_bytes: int | None = None,
) -> tuple[bytes, str]:
    """Validate uploaded raster bytes without creating app-managed image files."""
    if max_bytes is None:
        try:
            max_bytes = int(os.environ.get("SCAMSHIELD_SCREENSHOT_MAX_BYTES", MAX_SCREENSHOT_BYTES))
        except (TypeError, ValueError) as error:
            raise RuntimeError("SCAMSHIELD_SCREENSHOT_MAX_BYTES must be an integer.") from error
    if not 1 <= max_bytes <= 4_300_000:
        raise RuntimeError("SCAMSHIELD_SCREENSHOT_MAX_BYTES must be between 1 and 4300000.")
    if not upload.filename:
        raise RequestValidationError("empty_file_name", "Choose an image file.")

    extension = Path(upload.filename).suffix.lower()
    expected = SUPPORTED_IMAGES.get(extension)
    if expected is None:
        raise RequestValidationError("unsupported_image", "Use a JPG, JPEG, PNG, or WEBP image.")
    mime_type, expected_format = expected
    if upload.mimetype != mime_type:
        raise RequestValidationError("invalid_image_type", "The filename and image content type must match.")

    image_bytes = upload.stream.read(max_bytes + 1)
    if not image_bytes:
        raise RequestValidationError("empty_file", "The selected image is empty.")
    if len(image_bytes) > max_bytes:
        raise RequestValidationError("file_too_large", "The image exceeds the configured upload limit.", 413)

    # Lazy import keeps text and URL APIs available if the optional image dependency is absent.
    try:
        from PIL import Image, UnidentifiedImageError
    except ImportError as error:
        raise RequestValidationError(
            "image_validation_unavailable",
            "Image validation is unavailable until Pillow is installed.",
            503,
        ) from error

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(image_bytes)) as image:
                if image.format != expected_format:
                    raise RequestValidationError(
                        "image_content_mismatch", "The image data does not match its file extension."
                    )
                if image.width < 1 or image.height < 1 or image.width * image.height > MAX_IMAGE_PIXELS:
                    raise RequestValidationError(
                        "image_dimensions_too_large", "Image dimensions exceed the safe processing limit.", 413
                    )
                if getattr(image, "n_frames", 1) > 1:
                    raise RequestValidationError("animated_image_not_supported", "Use a single-frame screenshot.")
                image.verify()
    except RequestValidationError:
        raise
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError, Image.DecompressionBombError, Image.DecompressionBombWarning) as error:
        raise RequestValidationError("invalid_image", "The selected file is not a valid supported image.") from error

    return image_bytes, mime_type


class ScreenshotVLMService:
    def __init__(
        self,
        provider: Any,
        image_validator: Callable[[FileStorage], tuple[bytes, str]] | None = None,
    ) -> None:
        self.provider = provider
        self.image_validator = image_validator or validate_screenshot_upload

    def analyze(self, upload: FileStorage, language: str) -> dict[str, Any]:
        if not self.provider or not self.provider.is_configured:
            raise RequestValidationError(
                "vlm_not_configured",
                "Screenshot VLM is unavailable. Configure the backend AI provider.",
                503,
            )
        image_bytes, mime_type = self.image_validator(upload)
        try:
            assessment = self.provider.analyze_image(image_bytes, mime_type, language)
        except AIProviderError as error:
            raise provider_request_error(error) from error

        return {
            "success": True,
            "language": language,
            "analysisMethod": (
                "gemini_vlm"
                if getattr(self.provider, "provider_name", "openai") == "gemini"
                else "openai_vlm"
            ),
            **assessment,
        }
