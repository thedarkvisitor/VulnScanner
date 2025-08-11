import xml.etree.ElementTree as ET
from typing import List

from ..models import Finding, Severity, Category


def parse_nmap_xml(path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        tree = ET.parse(path)
    except ET.ParseError:
        return findings

    root = tree.getroot()
    for host in root.findall("host"):
        address_elem = host.find("address[@addrtype='ipv4']") or host.find("address")
        host_addr = address_elem.get("addr") if address_elem is not None else None

        ports_elem = host.find("ports")
        if ports_elem is None:
            continue
        for port in ports_elem.findall("port"):
            portid = port.get("portid")
            protocol = port.get("protocol")
            state_elem = port.find("state")
            state = state_elem.get("state") if state_elem is not None else "unknown"
            service_elem = port.find("service")
            service_name = service_elem.get("name") if service_elem is not None else None

            if state == "open":
                title = f"Open port {portid}/{protocol} ({service_name or 'unknown'})"
                desc = f"Port {portid}/{protocol} is open on {host_addr}. Service: {service_name or 'unknown'}."
                findings.append(
                    Finding(
                        source="nmap",
                        title=title,
                        description=desc,
                        severity=Severity.INFO,
                        category=Category.NETWORK,
                        host=host_addr,
                        port=portid,
                        protocol=protocol,
                    )
                )

            # Parse script outputs that may indicate vulnerabilities
            for script in port.findall("script"):
                script_id = script.get("id") or "script"
                script_output = script.get("output") or ""
                if script_output.strip():
                    title = f"Nmap script {script_id} finding on {portid}/{protocol}"
                    desc = f"Script {script_id} reported: {script_output}"
                    findings.append(
                        Finding(
                            source="nmap",
                            title=title,
                            description=desc,
                            severity=Severity.MEDIUM,
                            category=Category.NETWORK,
                            host=host_addr,
                            port=portid,
                            protocol=protocol,
                        )
                    )

    return findings