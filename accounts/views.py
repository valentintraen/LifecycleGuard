from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth import views as auth_views
from django.contrib.auth.forms import SetPasswordForm
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from . import services
from .access import public, requires
from .forms import LoginForm, OwnPasswordForm, UserCreateForm, UserEditForm
from .models import User
from .roles import Role

LAST_ADMIN = "This is the last active admin: it cannot be deleted, disabled or demoted."

login = public(
    auth_views.LoginView.as_view(
        template_name="accounts/login.html",
        authentication_form=LoginForm,
        redirect_authenticated_user=True,
    )
)
logout = requires(Role.VIEWER, with_temporary_password=True)(auth_views.LogoutView.as_view())


@requires(Role.VIEWER, with_temporary_password=True)
@sensitive_post_parameters()
@require_http_methods(["GET", "POST"])
def password_change(request):
    form = OwnPasswordForm(request.user, request.POST or None)
    if form.is_valid():
        services.change_own_password(request.user, form.cleaned_data["new_password1"])
        update_session_auth_hash(request, request.user)
        messages.success(request, "Password changed.")
        return redirect("home")
    return render(request, "accounts/password_change.html", {"form": form})


@requires(Role.ADMIN)
@require_safe
def user_list(request):
    blind = set(services.blind_accounts().values_list("pk", flat=True))
    context = {"users": User.objects.prefetch_related("tags"), "blind": blind}
    return render(request, "accounts/user_list.html", context)


@requires(Role.ADMIN)
@sensitive_post_parameters()
@require_http_methods(["GET", "POST"])
def user_create(request):
    form = UserCreateForm(request.POST or None)
    if form.is_valid():
        user = form.save(commit=False)
        services.create_user(
            request.user, user, form.cleaned_data["password1"], form.cleaned_data["tags"]
        )
        messages.success(request, f"User {user.username} created.")
        return redirect("user_list")
    return render(request, "accounts/user_create.html", {"form": form})


@requires(Role.ADMIN)
@require_http_methods(["GET", "POST"])
def user_edit(request, pk):
    user = get_object_or_404(User, pk=pk)
    # The form writes the submitted values into its instance: give it a separate one.
    form = UserEditForm(request.POST or None, instance=User.objects.get(pk=pk))
    if form.is_valid():
        try:
            services.update_user(request.user, pk, **form.cleaned_data)
        except services.LastAdminError:
            form.add_error(None, LAST_ADMIN)
        else:
            messages.success(request, f"User {user.username} saved.")
            return redirect("user_list")
    return render(request, "accounts/user_edit.html", {"form": form, "account": user})


@requires(Role.ADMIN)
@sensitive_post_parameters()
@require_http_methods(["GET", "POST"])
def user_password(request, pk):
    user = get_object_or_404(User, pk=pk)
    form = SetPasswordForm(user, request.POST or None)
    if form.is_valid():
        services.set_temporary_password(request.user, pk, form.cleaned_data["new_password1"])
        messages.success(request, f"Temporary password set for {user.username}.")
        return redirect("user_list")
    return render(request, "accounts/user_password.html", {"form": form, "account": user})


@requires(Role.ADMIN)
@require_POST
def user_unlock(request, pk):
    user = get_object_or_404(User, pk=pk)
    services.unlock_user(request.user, pk)
    messages.success(request, f"User {user.username} unlocked.")
    return redirect("user_list")


@requires(Role.ADMIN)
@require_http_methods(["GET", "POST"])
def user_delete(request, pk):
    user = get_object_or_404(User, pk=pk)
    error = None
    if request.method == "POST":
        try:
            services.delete_user(request.user, pk)
        except services.LastAdminError:
            error = LAST_ADMIN
        else:
            messages.success(request, f"User {user.username} deleted.")
            return redirect("user_list")
    return render(request, "accounts/user_delete.html", {"account": user, "error": error})
