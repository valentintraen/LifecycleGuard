"""Products of endoflife.date chosen without a person, when there is no doubt.

Only the worker calls `update`. What a person chose is never changed.
"""

import json

from django.db import transaction

from catalog.models import Component, Detector

from . import services
from .models import ManualDate, Product, ProductMatch

_last = None  # what this process already read: most calls have nothing to do


def key_of(component):
    """What an automatic choice depends on. The data of the site alone never removes one."""
    return json.dumps([component.name, component.eol_hint, services.targets_of(component)])


def update():
    """Called often by the worker."""
    global _last
    state = [
        list(Component.objects.order_by("pk").values_list("pk", "name", "eol_hint")),
        list(Detector.objects.order_by("pk").values_list("component", "type", "target")),
        list(ProductMatch.objects.order_by("pk").values_list("pk", "product", "is_automatic")),
        list(Product.objects.order_by("pk").values_list("pk", "confirmed_at")),
        list(ManualDate.objects.order_by("pk").values_list("component", "eol_date")),
    ]
    if state == _last:
        return
    if state[3]:  # before the first import, nothing is known
        source = services.suggester()
        components = Component.objects.select_related("product_match__product")
        for component in components.prefetch_related("detectors"):
            match = getattr(component, "product_match", None)
            if match is None or match.is_automatic:
                choose(None, component.pk, source)
    _last = state


@transaction.atomic
def choose(author, component_pk, source, is_forced=False):
    """`is_forced`: a person gives up their own choice. Return False if there is one to keep."""
    component = Component.objects.select_for_update(no_key=True).filter(pk=component_pk).first()
    if component is None:
        return False
    match = ProductMatch.objects.filter(component=component).select_related("product").first()
    if match and not match.is_automatic and not is_forced:
        return False
    if match is None and not is_forced and component.manual_dates.exclude(eol_date=None).exists():
        return True  # a product would silently replace the dates of the end entered by a person
    name, reason = source.reliable(
        component.name, component.eol_hint, services.targets_of(component)
    )
    key = key_of(component)
    if name is None:
        # A new product of the site can add a doubt: the choice stays until the component changes.
        if match and (is_forced or match.key != key):
            services.write(author, component, match, services.UNDECIDED, is_automatic=True)
        return True
    product = Product.objects.get(name=name)
    if (
        match
        and match.is_automatic
        and (match.product, match.key, match.reason) == (product, key, reason)
    ):
        return True
    basis = match.basis if match and match.product == product else services.EOL
    services.write(author, component, match, product, basis, reason, key, is_automatic=True)
    return True
