from datetime import timedelta
import json

from django.contrib.auth import login
from django.contrib.auth import views as auth_views
from django.shortcuts import render, redirect, reverse
from django.contrib.auth import get_user_model
from django.http import Http404, JsonResponse
from django.utils import timezone
from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils.translation import gettext as _
from django.utils import translation
from django.views.decorators.http import require_POST
from django.shortcuts import get_object_or_404

from bugsink.app_settings import get_settings, CB_ANYBODY
from bugsink.decorators import atomic_for_request_method
from bugsink.middleware import get_chosen_language
from bugsink.utils import is_safe_next_url

from .forms import (
    AuthenticationForm,
    UserCreationForm,
    ResendConfirmationForm,
    RequestPasswordResetForm,
    SetPasswordForm,
    PreferencesForm,
    UserEditForm,
)
from .models import EmailVerification
from .tasks import send_confirm_email, send_reset_email
from .models import Web3Address, Web3LoginChallenge
from .web3 import (
    admin_uses_web3,
    can_remove_web3_address,
    create_challenge,
    normalize_web3_address,
    password_login_allowed,
    verify_challenge_signature,
)


User = get_user_model()


def web3_username(chain, normalized_address):
    return f"web3:{chain}:{normalized_address}"


class BugsinkLoginView(auth_views.LoginView):
    template_name = "bugsink/login.html"
    authentication_form = AuthenticationForm

    def dispatch(self, request, *args, **kwargs):
        self.password_login_allowed = password_login_allowed(User)
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        if not self.password_login_allowed:
            raise PermissionDenied("Password login is disabled after admin web3 setup")
        return super().post(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["password_login_allowed"] = self.password_login_allowed
        return context


def _json_body(request):
    try:
        return json.loads(request.body.decode("utf-8"))
    except json.JSONDecodeError as e:
        raise ValidationError("Invalid JSON body") from e


def _web3_error(message, status=400):
    return JsonResponse({"ok": False, "error": message}, status=status)


@require_POST
@atomic_for_request_method
def web3_challenge(request):
    try:
        data = _json_body(request)
    except ValidationError as e:
        return _web3_error(str(e))
    purpose = data.get("purpose", Web3LoginChallenge.PURPOSE_LOGIN)
    if purpose not in [Web3LoginChallenge.PURPOSE_LOGIN, Web3LoginChallenge.PURPOSE_LINK]:
        return _web3_error("Unknown web3 challenge purpose")
    if purpose == Web3LoginChallenge.PURPOSE_LINK and not request.user.is_authenticated:
        return _web3_error("Log in before linking a web3 address", status=403)

    try:
        challenge = create_challenge(data.get("chain", ""), data.get("address", ""), purpose)
    except ValidationError as e:
        return _web3_error(str(e))

    return JsonResponse({
        "ok": True,
        "challenge_id": str(challenge.id),
        "message": challenge.message,
    })


@require_POST
@atomic_for_request_method
def web3_verify(request):
    try:
        data = _json_body(request)
    except ValidationError as e:
        return _web3_error(str(e))
    try:
        challenge = Web3LoginChallenge.objects.get(id=data.get("challenge_id"), used_at=None)
    except (Web3LoginChallenge.DoesNotExist, ValidationError):
        return _web3_error("Invalid web3 challenge")

    if challenge.expires_at < timezone.now():
        return _web3_error("Expired web3 challenge")

    if not verify_challenge_signature(challenge, data.get("signature", "")):
        return _web3_error("Invalid web3 signature", status=403)

    try:
        chain, normalized_address = normalize_web3_address(challenge.chain, challenge.normalized_address)
        web3_address = Web3Address.objects.get(chain=chain, normalized_address=normalized_address, is_allowed=True)
    except (ValidationError, Web3Address.DoesNotExist):
        return _web3_error("This web3 address is not allowed", status=403)

    if challenge.purpose == Web3LoginChallenge.PURPOSE_LINK:
        if not request.user.is_authenticated:
            return _web3_error("Log in before linking a web3 address", status=403)
        if web3_address.user_id is not None and web3_address.user_id != request.user.id:
            return _web3_error("This web3 address is already linked", status=409)

        web3_address.user = request.user
        web3_address.address = normalized_address
        web3_address.save(update_fields=["user", "address", "updated_at"])
        challenge.used_at = timezone.now()
        challenge.save(update_fields=["used_at"])
        return JsonResponse({"ok": True})

    user = web3_address.user
    if user is None:
        user = User.objects.create_user(username=web3_username(chain, normalized_address))
        user.set_unusable_password()
        user.save(update_fields=["password"])
        web3_address.user = user
        web3_address.address = normalized_address
        web3_address.save(update_fields=["user", "address", "updated_at"])

    if not user.is_active:
        return _web3_error("This user is inactive", status=403)

    challenge.used_at = timezone.now()
    challenge.save(update_fields=["used_at"])
    next_url = data.get("next") or reverse("home")
    if not is_safe_next_url(next_url, request):
        next_url = reverse("home")

    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    return JsonResponse({"ok": True, "redirect_url": next_url})


@require_POST
@atomic_for_request_method
@login_required
def remove_web3_address(request, address_id):
    address = get_object_or_404(Web3Address, id=address_id, user=request.user)
    if not can_remove_web3_address(request.user, address):
        messages.error(request, _("You cannot remove your last usable web3 login address."))
        return redirect("preferences")

    address.user = None
    address.save(update_fields=["user", "updated_at"])
    messages.success(request, _("Removed web3 login address."))
    return redirect("preferences")


@atomic_for_request_method
@user_passes_test(lambda u: u.is_superuser)
def user_list(request):
    users = User.objects.all().order_by('username')

    if request.method == 'POST':
        full_action_str = request.POST.get('action')
        action, user_pk = full_action_str.split(":", 1)
        if action == "deactivate":
            user = User.objects.get(pk=user_pk)
            user.is_active = False
            user.save()

            messages.success(request, 'User %s deactivated' % user.username)
            return redirect('user_list')

        if action == "activate":
            user = User.objects.get(pk=user_pk)
            user.is_active = True
            user.save()

            messages.success(request, 'User %s activated' % user.username)
            return redirect('user_list')

        if action == "delete":
            user = User.objects.get(pk=user_pk)
            if user.is_active:
                messages.error(request, 'Cannot delete active user %s' % user.username)
            else:
                username = user.username
                user.delete()
                messages.success(request, 'User %s deleted' % username)
            return redirect('user_list')

    return render(request, 'users/user_list.html', {
        'users': users,
    })


@atomic_for_request_method
@user_passes_test(lambda u: u.is_superuser)
def user_edit(request, user_pk):
    user = User.objects.get(pk=user_pk)
    if request.method == 'POST':
        form = UserEditForm(request.POST, instance=user)

        if form.is_valid():
            form.save()
            return redirect("user_list")

    else:
        form = UserEditForm(instance=user)

    return render(request, "users/user_edit.html", {"form": form})


@atomic_for_request_method
def signup(request):
    if get_settings().USER_REGISTRATION != CB_ANYBODY:
        raise Http404("User self-registration is not allowed.")

    if request.method == 'POST':
        form = UserCreationForm(request.POST)

        if form.is_valid():
            if get_settings().USER_REGISTRATION_VERIFY_EMAIL:
                user = form.save(commit=False)
                user.is_active = False
                user.save()

                verification = EmailVerification.objects.create(user=user, email=user.username)
                send_confirm_email.delay(user.username, verification.token)

                return render(request, "users/confirm_email_sent.html", {"email": user.username})

            user = form.save()
            login(request, user)
            return redirect('home')
    else:
        form = UserCreationForm()

    return render(request, "signup.html", {"form": form})


@atomic_for_request_method
def confirm_email(request, token=None):
    # clean up expired tokens; doing this on every request is just fine, it saves us from having to run a cron job-like
    EmailVerification.objects.filter(
        created_at__lt=timezone.now() - timedelta(get_settings().USER_REGISTRATION_VERIFY_EMAIL_EXPIRY)).delete()

    try:
        verification = EmailVerification.objects.get(token=token)
    except EmailVerification.DoesNotExist:
        # good enough (though a special page might be prettier)
        raise Http404("Invalid or expired token")

    if request.method == 'POST':
        # We insist on POST requests to do the actual confirmation (at the cost of an extra click). See:
        # https://softwareengineering.stackexchange.com/a/422579/168778
        # there's no Django form (fields), there's just a button to generate the post request

        verification.user.is_active = True
        verification.user.save()
        verification.delete()

        # this mirrors the approach of what we do in password-resetting; and rightfully so because the in both cases
        # access to email is assumed to be sufficient proof of identity.
        login(request, verification.user)

        return redirect('home')

    return render(request, "users/confirm_email.html")


@atomic_for_request_method
def resend_confirmation(request):
    if request.method == 'POST':
        form = ResendConfirmationForm(request.POST)

        if form.is_valid():
            user = User.objects.get(username=form.cleaned_data['email'])
            if user.is_active:
                raise Http404("This email is already confirmed.")

            verification = EmailVerification.objects.create(user=user, email=user.username)
            send_confirm_email.delay(user.username, verification.token)
            return render(request, "users/confirm_email_sent.html", {"email": user.username})
    else:
        form = ResendConfirmationForm(data=request.GET)

    return render(request, "users/resend_confirmation.html", {"form": form})


@atomic_for_request_method
def request_reset_password(request):
    # something like this exists in Django too; copy-paste-modify from the other views was more simple than thoroughly
    # understanding the Django implementation and hooking into it.

    if request.method == 'POST':
        form = RequestPasswordResetForm(request.POST)

        if form.is_valid():
            user = User.objects.get(username=form.cleaned_data['email'])
            # if not user.is_active  no separate branch for this: password-reset implies email-confirmation

            # we reuse the EmailVerification model for password resets; security wise it doesn't matter, because the
            # visiting any link with the token implies control over the email account; and we have defined that such
            # control implies both verification and password-resetting.
            verification = EmailVerification.objects.create(user=user, email=user.username)
            send_reset_email.delay(user.username, verification.token)
            return render(request, "users/reset_password_email_sent.html", {"email": user.username})

    else:
        form = RequestPasswordResetForm()

    return render(request, "users/request_reset_password.html", {"form": form})


@atomic_for_request_method
def reset_password(request, token=None):
    # alternative name: set_password (because this one also works for initial setting of a password)

    # clean up expired tokens; doing this on every request is just fine, it saves us from having to run a cron
    # job-like thing
    EmailVerification.objects.filter(
        created_at__lt=timezone.now() - timedelta(get_settings().USER_REGISTRATION_VERIFY_EMAIL_EXPIRY)).delete()

    try:
        verification = EmailVerification.objects.get(token=token)
    except EmailVerification.DoesNotExist:
        # good enough (though a special page might be prettier)
        raise Http404("Invalid or expired token")

    user = verification.user
    if admin_uses_web3(user):
        raise Http404("Password reset is disabled for this account.")

    next_url = request.POST.get("next", request.GET.get("next", reverse("home")))

    if not is_safe_next_url(next_url, request):
        next_url = reverse("home")

    if request.method == 'POST':
        form = SetPasswordForm(user, request.POST)
        if form.is_valid():
            user.is_active = True  # password-reset implies email-confirmation
            user.set_password(form.cleaned_data['new_password1'])
            user.save()

            verification.delete()

            login(request, verification.user)

            return redirect(next_url)

    else:
        form = SetPasswordForm(user)

    return render(request, "users/reset_password.html", {"form": form, "next": next_url})


@atomic_for_request_method
# in the general case this is done by Middleware but we're under /accounts/, so we need it back.
# not security-critical because we simply get a failure on request.user if this wasn't there, but still the right thing.
@login_required
def preferences(request):
    user = request.user
    if request.method == 'POST':
        form = PreferencesForm(request.POST, instance=user)

        if form.is_valid():
            user = form.save()

            # activate the selected language immediately for the Success message; we've already passed the middleware
            # stage (which looked at the pre-change language), so we need to do this ourselves with the fresh value.
            translation.activate(get_chosen_language(user, request))

            messages.success(request, _("Updated preferences"))
            return redirect('preferences')

    else:
        form = PreferencesForm(instance=user)

    web3_addresses = list(user.web3_addresses.all().order_by("chain", "address"))

    return render(request, 'users/preferences.html', {
        'form': form,
        'web3_addresses': web3_addresses,
        'removable_web3_address_ids': [
            address.id for address in web3_addresses if can_remove_web3_address(user, address)
        ],
    })


DEBUG_CONTEXTS = {
    "confirm_email": {
        "site_title": get_settings().SITE_TITLE,
        "base_url": get_settings().BASE_URL + "/",
        "confirm_url": "http://example.com/confirm-email/1234567890abcdef",  # nonsense to avoid circular import
    },
    "reset_password_email": {
        "site_title": get_settings().SITE_TITLE,
        "base_url": get_settings().BASE_URL + "/",
        "reset_url": "http://example.com/reset-password/1234567890abcdef",  # nonsense to avoid circular import
    },
}


@atomic_for_request_method
def debug_email(request, template_name):
    return render(request, 'mails/' + template_name + ".html", DEBUG_CONTEXTS[template_name])
