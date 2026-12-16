import importlib
import inspect
from pathlib import Path


class BasePlugin:
    """Standard blueprint that every StegProbe format plugin must follow."""

    name = "base"
    supported_mimes = []

    def analyze(self, file_path):
        """Run forensic checks on a file and return a dictionary of findings."""
        raise NotImplementedError(f"{self.name} plugin has not implemented analyze()")

    def embed(self, carrier_path, payload_bytes, output_path, **kwargs):
        """Hide payload bytes inside a carrier file and save to output_path."""
        raise NotImplementedError(f"{self.name} plugin has not implemented embed()")

    def extract(self, stego_path, **kwargs):
        """Recover hidden payload bytes from a stego file."""
        raise NotImplementedError(f"{self.name} plugin has not implemented extract()")


def discover_plugins(plugins_dir="plugins"):
    """Scan the plugins folder, import each plugin file, and return active plugin instances."""
    loaded_plugins = []
    folder = Path(plugins_dir)

    if not folder.is_dir():
        return loaded_plugins

    for file_path in sorted(folder.glob("*.py")):
        # Skip internal Python files like __init__.py
        if file_path.name.startswith("_"):
            continue

        module_name = f"{folder.name}.{file_path.stem}"
        module = importlib.import_module(module_name)

        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, BasePlugin) and cls is not BasePlugin:
                loaded_plugins.append(cls())

    return loaded_plugins


def get_plugin_for_mime(mime_type, plugins=None):
    """Find and return the plugin that handles the given MIME type, or None."""
    active_plugins = plugins if plugins is not None else discover_plugins()

    for plugin in active_plugins:
        if mime_type in plugin.supported_mimes:
            return plugin

    return None