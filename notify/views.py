from django.contrib import messages
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.changes import save_form
from audit.pages import confirm_delete, edit, get_or_post
from jobs.services import worker_is_alive

from . import services
from .events import TEMPLATES
from .forms import ContactForm, LinkAddressForm, MessageFilterForm, NotificationForm
from .models import Contact, Delivery, LinkAddress, Notification

TEST_REQUESTED = "Test message requested. Its result will be on this page in a few seconds."


@requires(Role.ADMIN)
@require_safe
def webhook_list(request):
    context = {
        "contacts": services.contacts(),
        "notifications": services.notifications(),
        "worker_is_alive": worker_is_alive(),
        "site": services.site_url(""),
    }
    return render(request, "notify/webhook_list.html", context)


# Contact points


@requires(Role.ADMIN)
@sensitive_post_parameters()
@get_or_post
def contact_create(request):
    return _edit_contact(request, None)


@requires(Role.ADMIN)
@sensitive_post_parameters()
@get_or_post
def contact_edit(request, pk):
    return _edit_contact(request, pk)


def _edit_contact(request, pk):
    save, template = services.save_contact, "notify/contact_form.html"
    return edit(request, ContactForm, pk, "webhook_list", save=save, template=template)


@requires(Role.ADMIN)
@require_POST
def contact_test(request, pk):
    contact = get_object_or_404(Contact, pk=pk)
    if services.send_test(request.user, contact):
        messages.success(request, TEST_REQUESTED)
    else:
        messages.error(request, f"{contact}: a test message already waits.")
    return redirect("webhook_list")


@requires(Role.ADMIN)
@get_or_post
def contact_delete(request, pk):
    contact = get_object_or_404(Contact, pk=pk)
    consequence = "Its address, its secrets and the list of its messages are erased."
    if names := ", ".join(map(str, contact.notifications.all())):
        consequence = f"{consequence} These notifications are deleted too: {names}."
    return confirm_delete(request, contact, "webhook_list", consequence)


# Notifications


@requires(Role.ADMIN)
@require_safe
def notification_new(request):
    context = {"templates": TEMPLATES.items(), "has_contact": Contact.objects.exists()}
    return render(request, "notify/notification_new.html", context)


@requires(Role.ADMIN)
@get_or_post
def notification_create(request, template):
    if template not in TEMPLATES:
        raise Http404
    title = f"New notification: {TEMPLATES[template].label}"
    return _edit_notification(request, Notification(template=template), title)


@requires(Role.ADMIN)
@get_or_post
def notification_edit(request, pk):
    notification = get_object_or_404(Notification, pk=pk)
    return _edit_notification(request, notification, f"Edit {notification}")


def _edit_notification(request, notification, title):
    form, example = NotificationForm(request.POST or None, instance=notification), None
    if form.is_valid():
        if request.POST.get("action") != "preview":
            saved = services.save_notification(request.user, form)
            messages.success(request, f"Notification {saved} saved.")
            return redirect("webhook_list")
        example = form.example()
    context = {"form": form, "title": title, "cancel_url": "webhook_list", "example": example}
    context |= {"template": form.template, "address": example and services.site_url(example.path)}
    return render(request, "notify/notification_form.html", context)


@requires(Role.ADMIN)
@require_POST
def notification_test(request, pk):
    notification = get_object_or_404(Notification.objects.select_related("contact"), pk=pk)
    if services.send_test(request.user, notification.contact, notification):
        messages.success(request, TEST_REQUESTED)
    else:
        messages.error(request, f"{notification}: a test message already waits.")
    return redirect("webhook_list")


@requires(Role.ADMIN)
@get_or_post
def notification_delete(request, pk):
    notification = get_object_or_404(Notification, pk=pk)
    consequence = "Nothing more is told by it. The messages already written stay in the list."
    return confirm_delete(request, notification, "webhook_list", consequence)


@requires(Role.ADMIN)
@get_or_post
def webhook_address(request):
    """The address of the application in the links of the messages."""
    form = LinkAddressForm(request.POST or None, instance=LinkAddress.objects.first())
    if form.is_valid():
        save_form(request.user, form)
        messages.success(request, "Address of the links saved.")
        return redirect("webhook_list")
    context = {"form": form, "site": services.site_url("")}
    return render(request, "notify/link_address.html", context)


# Messages


@requires(Role.ADMIN)
@require_safe
def webhook_messages(request):
    form = MessageFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    found = Delivery.objects.select_related("contact", "notification")
    if contact := form.cleaned_data.get("contact"):
        found = found.filter(contact=contact)
    if state := form.cleaned_data.get("state"):
        found = found & services.wrong_messages() if state == "wrong" else found.filter(state=state)
    page = Paginator(found, 50).get_page(request.GET.get("page"))
    return render(request, "notify/webhook_messages.html", {"form": form, "page": page})


@requires(Role.ADMIN)
@require_POST
def webhook_send(request, pk):
    get_object_or_404(Delivery, pk=pk)
    if delivery := services.send_again(request.user, pk):
        messages.success(request, f"This message will be sent again: {delivery}.")
    else:
        messages.error(
            request,
            "Only a message that was not sent, of an enabled contact point, can be sent again.",
        )
    return redirect("webhook_messages")
