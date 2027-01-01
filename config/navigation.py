"""Panel of the dashboards, and administration area.

A page belongs to the entry whose prefixes start its internal name: `tag_edit` is in "Tags".
"""

from functools import lru_cache

from django.urls import resolve, reverse

from accounts.roles import role_allows

# [(category, [(label, page, prefixes of the internal names, icon)])]
DASHBOARDS = [
    ("Overview", [("Home", "home", ["home", "change_"], "home")]),
    (
        "End of life",
        [
            ("By software", "dashboard_eol", ["dashboard_eol"], "clock"),
            ("Calendar", "calendar", ["calendar"], "calendar"),
        ],
    ),
    ("Vulnerabilities", [("CVEs", "cve_list", ["cve_list", "cve_detail"], "shield")]),
    (
        "Software",
        [
            ("Versions in use", "software_list", ["software_"], "layers"),
            ("Where it is installed", "dashboard_places", ["dashboard_places"], "search"),
        ],
    ),
    (
        "Servers",
        [
            (
                "All servers",
                "server_list",
                [
                    "server_list",
                    "server_detail",
                    "server_test",
                    "server_collect",
                    "collect_",
                    "installation_",
                    "exemption_",
                ],
                "server",
            ),
            ("Software of a server", "dashboard_server", ["dashboard_server"], "list"),
            ("APT pins", "dashboard_pins", ["dashboard_pins"], "pin"),
            ("History", "dashboard_history", ["dashboard_history"], "history"),
        ],
    ),
]
MAIN = [entry[:3] for _, entries in DASHBOARDS for entry in entries]
# Drawn with a line, in a square of 24.
ICONS = {
    "home": "M3 11l9-7 9 7M5 10v10h5v-6h4v6h5V10",
    "clock": "M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18",
    "calendar": "M4 6h16v14H4zM4 10h16M8 3v4M16 3v4",
    "shield": "M12 3l8 3v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6zM12 8v5M12 16v.1",
    "layers": "M12 3l9 5-9 5-9-5zM3 12.5l9 5 9-5M3 17l9 5 9-5",
    "search": "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13M15.5 15.5L21 21",
    "server": "M4 4h16v7H4zM4 13h16v7H4zM8 7.5v.1M8 16.5v.1",
    "list": "M9 6h12M9 12h12M9 18h12M4 6v.1M4 12v.1M4 18v.1",
    "pin": "M9 3h6l-1 7 4 3v2H6v-2l4-3zM12 15v6",
    "history": "M4 5v5h5M4.5 10A8 8 0 1 1 4 13M12 8v5l3 2",
}
ADMINISTRATION = [
    (
        "Inventory",
        [
            (
                "Servers",
                "server_admin",
                ["server_admin", "server_create", "server_bulk", "server_edit", "server_delete"]
                + ["host_key_", "server_approve", "server_decommission", "server_return"],
            ),
            ("Tags", "tag_list", ["tag_"]),
            ("SSH profiles", "profile_list", ["profile_"]),
        ],
    ),
    (
        "Catalog",
        [
            ("Components", "component_list", ["component_"]),
            ("Suggestions", "suggestion_list", ["suggestion_"]),
            ("End of life", "eol_list", ["eol_"]),
            ("CVE products", "nvdproduct_list", ["nvdproduct_"]),
        ],
    ),
    (
        "Data",
        [
            ("CVE data", "cve_data", ["cve_data", "cve_import"]),
            ("NVD data", "nvd_data", ["nvd_"]),
            ("CVE scores", "score_data", ["score_"]),
        ],
    ),
    (
        "System",
        [
            ("System state", "system_state", ["system_"]),
            ("Backups", "backup_list", ["backup_"]),
            ("Updates", "update_state", ["update_"]),
            ("Job runs", "job_list", ["job_"]),
            ("Schedules", "schedule_list", ["schedule_"]),
            ("Internet access", "internet_access", ["internet_"]),
            ("Webhooks", "webhook_list", ["webhook_", "contact_", "notification_"]),
            ("API access", "token_list", ["token_"]),
            ("Users", "user_list", ["user_"]),
            ("Audit log", "audit_list", ["audit_"]),
        ],
    ),
]


@lru_cache
def _required_role(page):
    """The one that the view declares: the menu never repeats it."""
    return resolve(reverse(page)).func.required_role


def is_in(name, prefixes):
    return any(name.startswith(prefix) for prefix in prefixes)


def _entries(entries, role, current):
    """`current`: "page" for the page itself, "true" for another page of the same entry."""
    entries = [(*entry, "")[:4] for entry in entries]
    return [
        {
            "label": label,
            "url": reverse(page),
            "current": "page" if current == page else "true" if is_in(current, prefixes) else "",
            "icon": ICONS.get(icon, ""),
        }
        for label, page, prefixes, icon in entries
        if role_allows(role, _required_role(page))
    ]


def navigation(request):
    """Context processor. Nothing without an account, or before the password is changed."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or user.must_change_password:
        return {}
    current = request.resolver_match.url_name if request.resolver_match else ""
    areas = [(title, _entries(rows, user.role, current)) for title, rows in ADMINISTRATION]
    areas = [(title, rows) for title, rows in areas if rows]
    dashboards = [(title, _entries(rows, user.role, current)) for title, rows in DASHBOARDS]
    is_inside = any(row["current"] for _, rows in areas for row in rows)
    return {
        "dashboards": dashboards,
        "administration_url": areas[0][1][0]["url"] if areas else "",
        "is_administration": is_inside,
        "administration": areas if is_inside else [],
    }
