from abc import ABC, abstractmethod

from soc_triage.config import TriageConfig
from soc_triage.models import Finding, LogEvent


class Detector(ABC):
    name: str = "BaseDetector"

    def __init__(self, config: TriageConfig) -> None:
        self.config = config

    @abstractmethod
    def detect(self, events: list[LogEvent]) -> list[Finding]:
        """Analyse events and return a list of findings."""
