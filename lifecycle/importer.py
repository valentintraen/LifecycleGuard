"""Import of the products and cycles of endoflife.date. Only the worker runs it."""

from django.db import transaction
from django.utils import timezone

from config_store.internet import InternetError, download
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import ensure_running

from .feed import HOST, PATH, FeedError, parse
from .models import Cycle, Import, Product

SECONDS = 60
MAX_BYTES = 20_000_000
KEPT = "The former dates are kept."


def run(job):
    """Run by the worker: return the status of the job, a message and the products not updated."""
    try:
        body = download(HOST, PATH, outbound_proxy(), max_bytes=MAX_BYTES, seconds=SECONDS)
        feed = parse(body, timezone.now())
        problems = _save(job, feed)
    except (InternetError, FeedError) as error:
        return Job.Status.FAILED, f"{error} {KEPT}"
    cycles = sum(len(product.cycles) for product in feed.products)
    message = f"Products: {len(feed.products)}, cycles: {cycles}."
    if problems:
        message += f" Products not updated: {len(problems)}. {KEPT}"
    return Job.Status.DONE, message, problems


@transaction.atomic
def _save(job, feed):
    ensure_running(job)
    now = timezone.now()
    last = Import.objects.select_for_update().first()
    if last and feed.generated_at < last.generated_at:
        raise FeedError("The answer is older than the data already imported.")
    known = {product.name: product for product in Product.objects.select_for_update()}
    valid = {product.name for product in feed.products}
    # A half-empty answer is a failure of the site, not the end of half of the products.
    if len(valid) <= len(feed.invalid) or 2 * len(valid & known.keys()) < len(known):
        raise FeedError("Too many products are missing or not valid.")
    fields = ["label", "aliases", "identifiers", "confirmed_at", "published_at"]
    fields += ["labels", "problem"]
    rows = [
        Product(
            name=product.name,
            label=product.label,
            aliases=product.aliases,
            identifiers=product.identifiers,
            confirmed_at=now,
            published_at=feed.generated_at,
            labels=product.labels,
        )
        for product in feed.products
    ]
    Product.objects.bulk_create(
        rows, update_conflicts=True, unique_fields=["name"], update_fields=fields
    )
    ids = dict(Product.objects.filter(name__in=valid).values_list("name", "pk"))
    Cycle.objects.filter(product__name__in=valid).delete()
    Cycle.objects.bulk_create(
        [
            Cycle(
                product_id=ids[product.name],
                name=cycle.name,
                release_date=cycle.release_date,
                is_eol=cycle.is_eol,
                eol_date=cycle.eol_date,
                is_eoas=cycle.is_eoas,
                eoas_date=cycle.eoas_date,
                is_eoes=cycle.is_eoes,
                eoes_date=cycle.eoes_date,
                latest=cycle.latest,
                latest_date=cycle.latest_date,
            )
            for product in feed.products
            for cycle in product.cycles
        ],
        batch_size=2000,
    )
    missing = sorted(known.keys() - valid - feed.invalid.keys())
    Product.objects.filter(name__in=missing).update(problem=Product.Problem.MISSING)
    Product.objects.filter(name__in=feed.invalid).update(problem=Product.Problem.INVALID)
    Import(generated_at=feed.generated_at, succeeded_at=now).save()
    problems = [{"component": name, "reason": reason} for name, reason in feed.invalid.items()]
    return problems + [{"component": name, "reason": "no longer published"} for name in missing]
