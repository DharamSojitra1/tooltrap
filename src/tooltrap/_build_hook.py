"""Used by hatchling to add the dataset and the Docker files to a released package."""

from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

BUNDLED = ("dataset", "docker", "pyproject.toml", "README.md", "uv.lock")


class BundleHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        # Development installs use the repository. The scanner images are built
        # this way too, and must not contain the dataset with its labels.
        if version == "standard":
            for name in BUNDLED:
                build_data["force_include"][name] = f"tooltrap/bundled/{name}"
