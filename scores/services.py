from django.utils import timezone

from jobs.models import Job
from nvd import services as nvd

from .models import Epss, EpssFile
from .rules import MAX_AGE, WARNING_AGE, priority


def priorities(cves):
    """{CVE: Priority}. Never stored: a score that arrives late counts at once."""
    return read(cves)[1]


def read(cves):
    """({CVE: known to be exploited}, {CVE: Priority}): the first gives the second."""
    epss = {
        cve: (score, percentile)
        for cve, score, percentile in Epss.objects.filter(cve__in=cves).values_list(
            "cve", "score", "percentile"
        )
    }
    exploited, cvss = nvd.published(cves)  # None: the scores could not be read
    file = EpssFile.objects.first()
    # Without a known date, nothing says that the scores are recent.
    is_expired = not (file and file.published_at) or _is_older(file, MAX_AGE)
    return exploited, {
        cve: priority(epss.get(cve), cvss.get(cve, []), is_expired, exploited.get(cve))
        for cve in cves
    }


def _is_older(file, age):
    return bool(file and file.published_at) and timezone.now() - file.published_at > age


def data_status():
    file = EpssFile.objects.first()
    return {
        "file": file,
        "is_cvss_partial": bool(nvd.missing_years()),
        "is_nvd_old": nvd.is_old(),
        "is_old": _is_older(file, WARNING_AGE),
        "is_expired": _is_older(file, MAX_AGE),
        "is_running": Job.objects.filter(type=Job.Type.EPSS_IMPORT, status__in=Job.ACTIVE).exists(),
    }
