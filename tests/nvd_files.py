"""Fictional files with the format of the NVD."""

import gzip
import hashlib
import json


def cve(name="CVE-2024-0001", status="Analyzed", modified="2026-12-01T10:00:00.000", **fields):
    return {
        "id": name,
        "vulnStatus": status,
        "lastModified": modified,
        "published": "2024-01-01T10:00:00.000",
        "descriptions": [{"lang": "es", "value": "No"}, {"lang": "en", "value": "A fault."}],
        "metrics": {},
    } | fields


CPE = "cpe:2.3:a:example:tool:*:*:*:*:*:*:*:*"
FULL = {
    "configurations": [
        {
            "operator": "AND",
            "nodes": [
                {
                    "operator": "OR",
                    "negate": False,
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": CPE,
                            "versionStartIncluding": "1.0",
                            "versionEndExcluding": "1.4",
                            "matchCriteriaId": "0",
                        }
                    ],
                }
            ],
        }
    ],
    "affected": [
        {
            "source": "security@example.com",
            "affectedData": [
                {
                    "vendor": "Example",
                    "product": "Tool",
                    "repo": "ignored",
                    "versions": [{"version": "1.0", "lessThan": "1.4", "status": "affected"}],
                }
            ],
        }
    ],
    "metrics": {
        "ssvcV203": [{"source": "x"}],
        "cvssMetricV31": [
            {
                "source": "security@example.com",
                "type": "Secondary",
                "cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"},
            }
        ],
    },
    "cisaExploitAdd": "2026-01-02",
}


def text(*cves, total=None, **header):
    content = {
        "resultsPerPage": len(cves),
        "startIndex": 0,
        "totalResults": len(cves) if total is None else total,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-27T03:00:00.0",
    }
    content |= header | {"vulnerabilities": [{"cve": item} for item in cves]}
    return json.dumps(content).encode()


def meta(body, published="2026-12-27T03:00:00-05:00", **changes):
    values = {
        "lastModifiedDate": published,
        "size": len(body),
        "zipSize": 1,
        "gzSize": 1,
        "sha256": hashlib.sha256(body).hexdigest().upper(),
    } | changes
    return "\r\n".join(f"{key}:{value}" for key, value in values.items()).encode() + b"\r\n"


def packed(body):
    return gzip.compress(body, 1)
