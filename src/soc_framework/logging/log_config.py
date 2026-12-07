import json
import logging
import sys

from datetime import datetime, timezone
from pathlib import Path

class JSONFormat(logging.Formatter):
    def format(self, record):

        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name
        }

        fields = [
            "run_id",
            "investigation_id",
            "architecture",
            "stage",
            "event",
            "status",
            "duration_ms",
            "error_type",
            "tool",
            "return_code"
        ]

        for field in fields:

            value = getattr(record, field, None)

            if value is not None:
                log_entry[field] = value

        return json.dumps(log_entry)

    def configure_logging(self, log_file: str | Path = "logs/execution.json1", level: int = logging.INFO):

        framework_logger = logging.getLogger("soc_framework")

        framework_logger.setLevel(level)

        framework_logger.propogate = False

        if framework_logger.handlers:
            return

        log_path = Path(log_file)

        log_path.parent.mkdir(parents=True, exist_ok=True)

        formatter = JSONFormat()

        console_handler = logging.StreamHandler()

        file_handler = logging.FileHandler(log_path, encoding="utf-8")

        console_handler.setFormatter(formatter)
        file_handler.setFormatter(formatter)
        framework_logger.addHandler(console_handler)
        framework_logger.addHandler(file_handler)

