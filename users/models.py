import secrets
import uuid

from django.db import models
from django.contrib.auth.models import AbstractUser
from django.conf import settings
from django.utils.translation import gettext_lazy as _, get_language_info


def language_choices():
    items = [("auto", _("Auto (browser preference)"))]

    for code, _label in settings.LANGUAGES:
        info = get_language_info(code)
        label = info["name_local"] \
            if info["name_local"] == info["name_translated"] \
            else f"{info['name_local']} ({info['name_translated']})"
        items.append((code, label))
    return items


class User(AbstractUser):
    # > If you’re starting a new project, it’s highly recommended to set up a custom user model, even if the default
    # > User model is sufficient for you. This model behaves identically to the default user model, but you’ll be able
    # > to customize it in the future if the need arises

    # (The above is no longer the only reason for a custom User model, since we started introducing custom fields.
    # Regarding those fields, there is some pressure in the docs to put UserProfile fields in a separate model, but
    # as long as the number of fields is small I think the User model makes more sense. We can always push them out
    # later)

    send_email_alerts = models.BooleanField(default=True, blank=True)

    THEME_CHOICES = [
        ("system", _("System Default")),
        ("light", _("Light")),
        ("dark", _("Dark")),
    ]
    theme_preference = models.CharField(
        max_length=10,
        choices=THEME_CHOICES,
        default="system",
        blank=False,
    )
    language = models.CharField(
        _("Language"),
        max_length=10,
        choices=language_choices,
        default="auto",
        blank=False,
    )

    class Meta:
        db_table = 'auth_user'


class EmailVerification(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    email = models.EmailField()  # redundant, but future-proof for when we allow multiple emails per user
    token = models.CharField(max_length=64, default=secrets.token_urlsafe, blank=False, null=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user} ({self.email})"


class Web3Address(models.Model):
    CHAIN_EVM = "evm"
    CHAIN_SOL = "sol"
    CHAIN_CHOICES = [
        (CHAIN_EVM, "EVM"),
        (CHAIN_SOL, "Solana"),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="web3_addresses",
    )
    chain = models.CharField(max_length=10, choices=CHAIN_CHOICES)
    address = models.CharField(max_length=128)
    normalized_address = models.CharField(max_length=128)
    is_allowed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("chain", "normalized_address"),)

    def __str__(self):
        return f"{self.chain}:{self.address}"


class Web3LoginChallenge(models.Model):
    PURPOSE_LOGIN = "login"
    PURPOSE_LINK = "link"
    PURPOSE_CHOICES = [
        (PURPOSE_LOGIN, "Login"),
        (PURPOSE_LINK, "Link account"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    chain = models.CharField(max_length=10, choices=Web3Address.CHAIN_CHOICES)
    address = models.CharField(max_length=128)
    normalized_address = models.CharField(max_length=128)
    purpose = models.CharField(max_length=10, choices=PURPOSE_CHOICES)
    nonce = models.CharField(max_length=64, default=secrets.token_urlsafe)
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"{self.purpose} {self.chain}:{self.address}"
