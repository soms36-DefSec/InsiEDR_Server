"""Server-side model integration layer (Phase M).

The server never imports model code. It reads a model folder's ``model.json``
manifest, talks to the model through files and a subprocess CLI, and validates
what comes back. See ``docs/MODEL_INTEGRATION_CONTRACT.md``.
"""
from server.models.manifest import ModelManifest, load_manifest
from server.models.outputs import ModelOutputError, OutputValidation, validate_outputs
from server.models.registry import (
    DiscoveryResult, discover_model, get_active_manifest, get_active_model, refresh_active_model,
)

__all__ = [
    "DiscoveryResult",
    "ModelManifest",
    "ModelOutputError",
    "OutputValidation",
    "discover_model",
    "get_active_manifest",
    "get_active_model",
    "load_manifest",
    "refresh_active_model",
    "validate_outputs",
]
