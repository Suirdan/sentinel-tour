from dataclasses import dataclass, field
from typing import Any

@dataclass
class SchedulerConfig:
    interval_minutes: int = 30
    max_instances: int = 1
    misfire_grace_time: int = 60

@dataclass
class AppConfig:
    scheduler: SchedulerConfig = field(default_factory=SchedulerConfig)

def load_config() -> AppConfig:
    return AppConfig()
