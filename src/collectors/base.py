"""Abstract base class for all data source collectors."""
from abc import ABC, abstractmethod
from typing import Any, Dict


class Collector(ABC):
    """Abstract collector. Subclasses must implement collect()."""

    name: str = "Base"

    @abstractmethod
    def collect(self, target: str) -> Dict[str, Any]:
        """Collect data for the given target.

        Args:
            target: a domain name or IP address.

        Returns:
            A dictionary containing the collector's output. On failure the
            dictionary must contain an 'error' key and a 'source' key.
        """
        raise NotImplementedError

    def _error(self, message: str) -> Dict[str, Any]:
        """Return a standard error dictionary."""
        return {"source": self.name, "error": message}
