from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.debug import sensitive_post_parameters

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post

from .forms import OutboundProxyForm
from .models import OutboundProxy
from .services import save_proxy


@requires(Role.ADMIN)
@sensitive_post_parameters()
@get_or_post
def internet_access(request):
    form = OutboundProxyForm(request.POST or None, instance=OutboundProxy.objects.first())
    if form.is_valid():
        proxy = save_proxy(request.user, form)
        messages.success(request, "Internet access saved.")
        if form.cleaned_data["password"] and proxy.address.startswith("http://"):
            messages.warning(request, "This password travels in clear text to the proxy.")
        return redirect("internet_access")
    return render(request, "config_store/internet_access.html", {"form": form})
