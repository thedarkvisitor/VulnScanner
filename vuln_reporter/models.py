from dataclasses import dataclass
from enum import Enum
from typing import Optional, Dict


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Category(str, Enum):
    ACTIVE_DIRECTORY = "Active Directory"
    WEB_APPLICATION = "Web Application"
    NETWORK = "Network"
    OTHER = "Other"


@dataclass
class Finding:
    source: str
    title: str
    description: str
    severity: Severity
    category: Category
    host: Optional[str] = None
    port: Optional[str] = None
    protocol: Optional[str] = None
    cve: Optional[str] = None
    references: Optional[Dict[str, str]] = None