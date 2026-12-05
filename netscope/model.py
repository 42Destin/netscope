from dataclasses import dataclass, field


@dataclass
class Service:
    port: int
    proto: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    cpe: list = field(default_factory=list)

    def banner(self):
        bits = [self.product, self.version, self.extra]
        s = " ".join(b for b in bits if b)
        return s or self.name or "unknown"


@dataclass
class Host:
    ip: str
    hostname: str = ""
    state: str = "up"
    services: list = field(default_factory=list)


@dataclass
class Finding:
    host: str
    port: int
    proto: str
    service: str
    title: str
    cvss: float
    access: str
    confidence: str
    kev: bool
    exploit: dict
    howto: str
    refs: list
    cve: str = ""
    nse: str = ""
    manual: str = ""
    score: int = 0
    severity: str = "low"
