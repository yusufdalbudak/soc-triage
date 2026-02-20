from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator

from soc_triage.models import LogEvent


class LogParser(ABC):
    def __init__(self, file_path: Path) -> None:
        self.file_path = file_path

    @abstractmethod
    def parse(self) -> Iterator[LogEvent]:
        """Yield LogEvent objects parsed from the log file."""
