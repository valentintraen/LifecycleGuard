"""Several lists on one page, each one with its own pages."""

from django.core.paginator import Paginator

SIZE = 100


def section_pages(query, sections):
    """{section: Page} of {section: rows}. `query`: request.GET, where a section has its number.

    The other lists keep their page in the links. `is_asked`: a person is reading this list.
    """
    pages = {}
    for name, rows in sections.items():
        page = pages[name] = Paginator(rows, SIZE).get_page(query.get(name))
        page.name, page.is_asked = name, name in query
        page.previous = page.has_previous() and _link(query, name, page.number - 1)
        page.next = page.has_next() and _link(query, name, page.number + 1)
    return pages


def _link(query, name, number):
    query = query.copy()
    query[name] = number
    return f"?{query.urlencode()}#{name}"
