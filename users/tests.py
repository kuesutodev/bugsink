from contextlib import contextmanager, redirect_stdout
import base64
from datetime import timedelta
from io import StringIO
from importlib import import_module
import json
import tempfile
from unittest.mock import patch

import base58
from eth_account import Account
from eth_account.messages import encode_defunct
from nacl.signing import SigningKey

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django.test import Client, override_settings as override_django_settings
from django.urls import reverse
from django.utils import timezone

from bugsink.app_settings import CB_ANYBODY, get_settings, override_settings
from bugsink.test_utils import TransactionTestCase25251 as TransactionTestCase
from bugsink.transaction import immediate_atomic
from bsmain.models import AuthToken
from projects.models import Project, ProjectMembership, ProjectRole
from teams.models import Team, TeamMembership, TeamRole

from .forms import PreferencesForm
from .models import EmailVerification, Web3Address, Web3LoginChallenge
from .web3 import parse_allowlist_line, sync_web3_allowlist


User = get_user_model()


@override_django_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class AccountEntryPointsTestCase(TransactionTestCase):
    def test_login_updates_last_login_and_starts_a_session(self):
        user = User.objects.create_user(username="login@example.com", password="SecureLoginPassword2026!")

        response = self.client.post(reverse("login"), {
            "username": user.username, "password": "SecureLoginPassword2026!",
        })

        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        user.refresh_from_db()
        self.assertIsNotNone(user.last_login)
        self.assertEqual(str(user.pk), self.client.session["_auth_user_id"])

    def test_signup_without_email_verification_logs_in_the_new_user(self):
        get_settings()
        with override_settings(USER_REGISTRATION=CB_ANYBODY, USER_REGISTRATION_VERIFY_EMAIL=False):
            response = self.client.post(reverse("signup"), {
                "username": "signup@example.com",
                "password1": "SecureSignupPassword2026!", "password2": "SecureSignupPassword2026!",
            })

        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        user = User.objects.get(username="signup@example.com")
        self.assertEqual(user.username, user.email)
        self.assertTrue(user.is_active)
        self.assertTrue(user.check_password("SecureSignupPassword2026!"))
        self.assertEqual(str(user.pk), self.client.session["_auth_user_id"])

    def test_signup_with_email_verification_sends_a_confirmation(self):
        get_settings()
        with override_settings(USER_REGISTRATION=CB_ANYBODY, USER_REGISTRATION_VERIFY_EMAIL=True):
            response = self.client.post(reverse("signup"), {
                "username": "pending@example.com",
                "password1": "SecureSignupPassword2026!", "password2": "SecureSignupPassword2026!",
            })

        self.assertEqual(200, response.status_code)
        user = User.objects.get(username="pending@example.com")
        self.assertFalse(user.is_active)
        self.assertTrue(user.check_password("SecureSignupPassword2026!"))
        verification = EmailVerification.objects.get(user=user)
        self.assertEqual([user.email], mail.outbox[0].to)
        self.assertIn(verification.token, mail.outbox[0].body)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_welcome_command_sends_a_password_setup_link(self):
        user = User.objects.create_user(username="welcome@example.com", email="welcome@example.com", is_active=False)

        with redirect_stdout(StringIO()):
            call_command("send_welcome_email", email=user.email, reason="Your account is ready")

        verification = EmailVerification.objects.get(user=user)
        self.assertEqual([user.email], mail.outbox[0].to)
        self.assertIn(verification.token, mail.outbox[0].body)
        self.assertIn("Your account is ready", mail.outbox[0].body)


class UserDeactivationTestCase(TransactionTestCase):
    def test_deactivation_revokes_memberships_tokens_privileges_and_sessions(self):
        admin = User.objects.create_superuser(username="admin@example.com", password="test")
        user = User.objects.create_superuser(username="former-admin@example.com", password="old-password")
        team = Team.objects.create(name="Old team")
        project = Project.objects.create(name="Old project", team=team)
        TeamMembership.objects.create(team=team, user=user, role=TeamRole.ADMIN, accepted=True)
        ProjectMembership.objects.create(project=project, user=user, role=ProjectRole.ADMIN, accepted=False)
        verification = EmailVerification.objects.create(user=user, email=user.username)
        token = AuthToken.objects.create(user=user, is_user_bound=True, projects_read=True)
        service_token = AuthToken.objects.create(project=project, is_project_bound=True, projects_read=True)
        old_session = Client()
        old_session.force_login(user)
        self.client.force_login(admin)

        response = self.client.post(reverse("user_list"), {"action": f"deactivate:{user.pk}"})

        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.is_deactivated)
        self.assertFalse(user.is_active)
        self.assertFalse(user.is_superuser)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(TeamMembership.objects.filter(user=user).exists())
        self.assertFalse(ProjectMembership.objects.filter(user=user).exists())
        self.assertFalse(EmailVerification.objects.filter(pk=verification.pk).exists())
        self.assertFalse(AuthToken.objects.filter(pk=token.pk).exists())
        self.assertTrue(AuthToken.objects.filter(pk=service_token.pk).exists())

        self.client.post(reverse("user_list"), {"action": f"activate:{user.pk}"})
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_deactivated)
        self.assertEqual(old_session.get(reverse("preferences")).status_code, 302)
        self.assertFalse(old_session.login(username=user.username, password="old-password"))
        self.assertFalse(TeamMembership.objects.filter(user=user).exists())
        self.assertFalse(AuthToken.objects.filter(pk=token.pk).exists())

    def test_deactivated_user_cannot_request_or_redeem_email_recovery(self):
        user = User.objects.create_user(
            username="deactivated@example.com", email="deactivated@example.com",
            is_active=False, is_deactivated=True, password="old-password")
        verification = EmailVerification.objects.create(user=user, email=user.username)

        for view in ["request_reset_password", "resend_confirmation"]:
            response = self.client.post(reverse(view), {"email": user.username})
            self.assertEqual(response.status_code, 404)

        for view in ["confirm_email", "reset_password"]:
            response = self.client.post(reverse(view, kwargs={"token": verification.token}), {
                "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
            })
            self.assertEqual(response.status_code, 404)

        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertTrue(user.check_password("old-password"))
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(EmailVerification.objects.filter(user=user).count(), 1)

    @patch("users.views.send_reset_email.delay")
    def test_active_user_can_request_and_complete_password_reset(self, send_reset):
        user = User.objects.create_user(username="active@example.com", password="old-password")

        response = self.client.post(reverse("request_reset_password"), {"email": user.username})

        self.assertEqual(response.status_code, 200)
        verification = EmailVerification.objects.get(user=user)
        send_reset.assert_called_once_with(user.username, verification.token)
        response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}))
        response = self.client.post(response["Location"], {
            "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
        })
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(user.check_password("NewSecurePassw0rd!"))
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))

    @patch("users.views.send_confirm_email.delay")
    def test_unconfirmed_signup_can_resend_confirmation_but_not_request_password_reset(self, send_confirmation):
        user = User.objects.create_user(username="pending@example.com", is_active=False, password="signup-password")

        response = self.client.post(reverse("request_reset_password"), {"email": user.username})
        self.assertEqual(response.status_code, 404)
        self.assertFalse(EmailVerification.objects.filter(user=user).exists())

        response = self.client.post(reverse("resend_confirmation"), {"email": user.username})
        self.assertEqual(response.status_code, 200)
        verification = EmailVerification.objects.get(user=user)
        send_confirmation.assert_called_once_with(user.username, verification.token)

        response = self.client.post(reverse("confirm_email", kwargs={"token": verification.token}))
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(user.check_password("signup-password"))


class ExistingInactiveUsersMigrationTestCase(TransactionTestCase):
    def test_only_recent_unconfirmed_accounts_are_preserved(self):
        now = timezone.now()
        team = Team.objects.create(name="Existing team")
        project = Project.objects.create(name="Existing project", team=team)
        cases = [
            # name, account age, token age, previously logged in, privileged, remains pending
            ("pending", 30, 30, False, False, True),
            ("old-account", 61, 10, False, False, False),
            ("expired-token", 30, 61, False, False, False),
            ("no-token", 30, None, False, False, False),
            ("previous-login", 30, 10, True, False, False),
            ("privileged", 30, 10, False, True, False),
        ]
        for name, account_age, token_age, logged_in, privileged, pending in cases:
            user = User.objects.create_user(
                username=name, is_active=False, password="signup-password",
                date_joined=now - timedelta(seconds=account_age),
                last_login=now if logged_in else None, is_superuser=privileged, is_staff=privileged)
            TeamMembership.objects.create(team=team, user=user)
            ProjectMembership.objects.create(project=project, user=user)
            AuthToken.objects.create(user=user, is_user_bound=True)
            if token_age is not None:
                verification = EmailVerification.objects.create(user=user, email="user@example.com")
                EmailVerification.objects.filter(pk=verification.pk).update(
                    created_at=now - timedelta(seconds=token_age))

        active_user = User.objects.create_superuser(username="active", password="test")
        migration = import_module("users.migrations.0006_deactivate_existing_users")
        historical_apps = MigrationLoader(connection).project_state().apps
        get_settings()
        with override_settings(USER_REGISTRATION_VERIFY_EMAIL_EXPIRY=60), connection.schema_editor() as schema_editor:
            migration.deactivate_existing_users(historical_apps, schema_editor)

        for name, _, _, _, _, pending in cases:
            user = User.objects.get(username=name)
            self.assertEqual(user.is_deactivated, not pending, name)
            self.assertFalse(user.is_active, name)
            self.assertEqual(user.has_usable_password(), pending, name)
            self.assertFalse(user.is_superuser, name)
            self.assertFalse(user.is_staff, name)
            self.assertEqual(TeamMembership.objects.filter(user=user).exists(), pending, name)
            self.assertEqual(ProjectMembership.objects.filter(user=user).exists(), pending, name)
            self.assertEqual(AuthToken.objects.filter(user=user).exists(), pending, name)
            self.assertEqual(EmailVerification.objects.filter(user=user).exists(), pending, name)

        active_user.refresh_from_db()
        self.assertTrue(active_user.is_active)
        self.assertTrue(active_user.is_superuser)
        self.assertTrue(active_user.check_password("test"))


class EmailVerificationExpiryTestCase(TransactionTestCase):
    def _verification_for(self, email, age_seconds):
        user = User.objects.create_user(username=email, email=email, is_active=False)
        verification = EmailVerification.objects.create(user=user, email=email)
        EmailVerification.objects.filter(pk=verification.pk).update(
            created_at=timezone.now() - timedelta(seconds=age_seconds))
        return user, verification

    def test_recent_token_can_confirm_email(self):
        user, verification = self._verification_for("recent@example.com", 59)

        get_settings()
        with override_settings(USER_REGISTRATION_VERIFY_EMAIL_EXPIRY=60):
            response = self.client.post(reverse("confirm_email", kwargs={"token": verification.token}))

        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertFalse(EmailVerification.objects.filter(pk=verification.pk).exists())

    def test_expired_token_cannot_confirm_email(self):
        user, verification = self._verification_for("expired-confirm@example.com", 61)

        get_settings()
        with override_settings(USER_REGISTRATION_VERIFY_EMAIL_EXPIRY=60):
            response = self.client.get(reverse("confirm_email", kwargs={"token": verification.token}))

        self.assertEqual(response.status_code, 404)
        self.assertNotIn("_auth_user_id", self.client.session)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_expired_token_cannot_reset_password(self):
        user, verification = self._verification_for("expired-reset@example.com", 61)

        get_settings()
        with override_settings(USER_REGISTRATION_VERIFY_EMAIL_EXPIRY=60):
            response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}))

        self.assertEqual(response.status_code, 404)
        self.assertFalse(user.has_usable_password())


class ResetPasswordRedirectTestCase(TransactionTestCase):
    def _verification_for(self, email="user@example.com"):
        user = User.objects.create_user(username=email, email=email, is_active=False)
        return EmailVerification.objects.create(user=user, email=email)

    def test_reset_password_rejects_external_next_redirect(self):
        verification = self._verification_for()
        self.client.get(reverse("reset_password", kwargs={"token": verification.token}))

        response = self.client.post(
            reverse("reset_password", kwargs={"token": "set-password"}),
            {
                "new_password1": "S3curePassw0rd!",
                "new_password2": "S3curePassw0rd!",
                "next": "https://evil.example/phish",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("home"))

    def test_reset_password_allows_local_next_redirect(self):
        verification = self._verification_for("local@example.com")
        self.client.get(reverse("reset_password", kwargs={"token": verification.token}))

        response = self.client.post(
            reverse("reset_password", kwargs={"token": "set-password"}),
            {
                "new_password1": "S3curePassw0rd!",
                "new_password2": "S3curePassw0rd!",
                "next": "/accounts/preferences/",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/accounts/preferences/")

    def test_reset_form_uses_session_token_and_cannot_be_cached(self):
        verification = self._verification_for()
        reset_url = reverse("reset_password", kwargs={"token": "set-password"})
        other_browser = Client()
        self.assertEqual(other_browser.get(reset_url).status_code, 404)

        response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}), {
            "next": reverse("preferences"),
        })

        self.assertEqual(response.status_code, 302)
        self.assertNotIn(verification.token, response["Location"])
        self.assertIn("no-store", response["Cache-Control"])
        response = self.client.get(response["Location"])
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, verification.token)
        self.assertEqual(response.context["next"], reverse("preferences"))
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(other_browser.get(reset_url).status_code, 404)

        response = self.client.post(reset_url, {"new_password1": "one", "new_password2": "different"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        self.assertTrue(EmailVerification.objects.filter(pk=verification.pk).exists())

        response = self.client.post(reset_url, {
            "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
            "next": reverse("preferences"),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("preferences"))
        self.assertNotIn("_password_reset_token", self.client.session)
        self.assertEqual(self.client.get(reset_url).status_code, 404)


class CreateSetPasswordLinkCommandTestCase(TransactionTestCase):
    def test_create_set_password_link_prints_reset_password_url(self):
        user = User.objects.create_user(username="command@example.com", email="command@example.com")

        stdout = StringIO()
        call_command("create_set_password_link", "command@example.com", stdout=stdout)

        verification = EmailVerification.objects.get(user=user)
        self.assertEqual(
            stdout.getvalue().strip(),
            get_settings().BASE_URL + reverse("reset_password", kwargs={"token": verification.token}),
        )


class PreferencesPasswordTestCase(TransactionTestCase):
    def test_middleware_user_cannot_be_saved_directly_or_through_a_form(self):
        user = User.objects.create_user(username="preferences@example.com")
        self.client.force_login(user)
        response = self.client.get(reverse("preferences"))
        cached_user = response.wsgi_request.user
        form = PreferencesForm({
            "send_email_alerts": "False", "theme_preference": "dark", "language": "en",
        }, instance=cached_user)
        self.assertTrue(form.is_valid(), form.errors)

        with immediate_atomic():
            with self.assertRaisesMessage(RuntimeError, "Do not save request.user"):
                cached_user.save(update_fields=["theme_preference"])
            with self.assertRaisesMessage(RuntimeError, "Do not save request.user"):
                form.save()

            fresh_user = User.objects.get(pk=user.pk)
            self.assertEqual("system", fresh_user.theme_preference)
            fresh_user.theme_preference = "light"
            fresh_user.save(update_fields=["theme_preference"])

        user.refresh_from_db()
        self.assertEqual("light", user.theme_preference)

    def test_saving_preferences_does_not_restore_a_password_changed_after_authentication(self):
        user = User.objects.create_user(username="preferences@example.com", password="OldSecurePassw0rd!")
        self.client.force_login(user)
        user.set_password("NewSecurePassw0rd!")
        new_password_hash = user.password

        @contextmanager
        def change_password_before_write():
            # Middleware has loaded request.user; another writer changes the password before the view takes the lock.
            with immediate_atomic():
                User.objects.filter(pk=user.pk).update(password=new_password_hash)
            with immediate_atomic():
                yield

        with patch("bugsink.decorators.immediate_atomic", change_password_before_write):
            response = self.client.post(reverse("preferences"), {
                "send_email_alerts": "False", "theme_preference": "dark", "language": "en",
            })

        self.assertRedirects(response, reverse("preferences"), fetch_redirect_response=False)
        user.refresh_from_db()
        self.assertFalse(user.send_email_alerts)
        self.assertEqual("dark", user.theme_preference)
        self.assertEqual("en", user.language)
        self.assertEqual(new_password_hash, user.password)

    def test_change_password_page_can_change_own_password(self):
        user = User.objects.create_user(
            username="preferences@example.com",
            email="preferences@example.com",
            password="OldSecurePassw0rd!",
        )
        verification = EmailVerification.objects.create(user=user, email=user.email)
        self.client.force_login(user)

        preferences_response = self.client.get(reverse("preferences"))
        self.assertContains(preferences_response, reverse("change_password"))

        response = self.client.post(reverse("change_password"), {
            "old_password": "OldSecurePassw0rd!",
            "new_password1": "NewSecurePassw0rd!",
            "new_password2": "NewSecurePassw0rd!",
        })

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("preferences"))

        user.refresh_from_db()
        self.assertTrue(user.check_password("NewSecurePassw0rd!"))
        self.assertEqual(self.client.get(reverse("preferences")).status_code, 200)
        self.client.logout()
        response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}))
        self.assertEqual(response.status_code, 404)


class PasswordResetTokensTestCase(TransactionTestCase):
    def test_reset_invalidates_other_outstanding_email_links(self):
        user = User.objects.create_user(
            username="reset@example.com", email="reset@example.com", password="OldSecurePassw0rd!")
        verification = EmailVerification.objects.create(user=user, email=user.email)
        other_verification = EmailVerification.objects.create(user=user, email=user.email)
        other_user = User.objects.create_user(username="other@example.com")
        unrelated_verification = EmailVerification.objects.create(user=other_user, email=other_user.email)

        response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}))
        response = self.client.post(response["Location"], {
            "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
        })

        self.assertEqual(response.status_code, 302)
        self.assertFalse(EmailVerification.objects.filter(user=user).exists())
        self.assertTrue(EmailVerification.objects.filter(pk=unrelated_verification.pk).exists())
        self.client.logout()
        response = self.client.post(reverse("reset_password", kwargs={"token": other_verification.token}), {
            "new_password1": "AnotherSecurePassw0rd!", "new_password2": "AnotherSecurePassw0rd!",
        })
        self.assertEqual(response.status_code, 404)
        user.refresh_from_db()
        self.assertTrue(user.check_password("NewSecurePassw0rd!"))


class EmailChangeTokensTestCase(TransactionTestCase):
    def test_changing_email_invalidates_old_links_but_allows_new_recovery(self):
        user = User.objects.create_user(
            username="before@example.com", email="before@example.com", password="OldSecurePassw0rd!")
        verification = EmailVerification.objects.create(user=user, email=user.email)
        admin = User.objects.create_superuser(username="admin@example.com", password="test")
        self.client.force_login(admin)

        response = self.client.post(reverse("user_edit", kwargs={"user_pk": user.pk}), {
            "username": "after@example.com",
        })

        self.assertEqual(response.status_code, 302)
        self.assertFalse(EmailVerification.objects.filter(user=user).exists())
        self.client.logout()
        response = self.client.post(reverse("reset_password", kwargs={"token": verification.token}), {
            "new_password1": "AttackerSecurePassw0rd!", "new_password2": "AttackerSecurePassw0rd!",
        })
        self.assertEqual(response.status_code, 404)

        with patch("users.views.send_reset_email.delay") as send_reset:
            response = self.client.post(reverse("request_reset_password"), {"email": "after@example.com"})
        self.assertEqual(response.status_code, 200)
        verification = EmailVerification.objects.get(user=user)
        send_reset.assert_called_once_with("after@example.com", verification.token)
        response = self.client.get(reverse("reset_password", kwargs={"token": verification.token}))
        response = self.client.post(response["Location"], {
            "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
        })
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.check_password("NewSecurePassw0rd!"))

    def test_links_for_a_different_email_cannot_confirm_or_reset(self):
        user = User.objects.create_user(username="current@example.com", email="current@example.com", is_active=False)
        verification = EmailVerification.objects.create(user=user, email="previous@example.com")

        for view in ["confirm_email", "reset_password"]:
            response = self.client.post(reverse(view, kwargs={"token": verification.token}), {
                "new_password1": "NewSecurePassw0rd!", "new_password2": "NewSecurePassw0rd!",
            })
            self.assertEqual(response.status_code, 404)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertFalse(user.has_usable_password())


class Web3AuthTestCase(TransactionTestCase):
    def setUp(self):
        super().setUp()
        self.evm_account = Account.create()
        self.sol_key = SigningKey.generate()
        self.sol_address = base58.b58encode(bytes(self.sol_key.verify_key)).decode("ascii")

    def _post_json(self, url, payload):
        return self.client.post(url, data=json.dumps(payload), content_type="application/json")

    def test_allowlist_parsing_and_sync(self):
        self.assertEqual(
            ("evm", self.evm_account.address),
            parse_allowlist_line(self.evm_account.address.lower()),
        )
        self.assertEqual(("sol", self.sol_address), parse_allowlist_line(f"solana:{self.sol_address}"))

        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write(f"# comment\n{self.evm_account.address.lower()}\n{self.sol_address}\n")
            f.flush()
            self.assertEqual(2, sync_web3_allowlist(f.name))

            self.assertTrue(
                Web3Address.objects.filter(
                    chain="evm", normalized_address=self.evm_account.address, is_allowed=True
                ).exists()
            )
            self.assertTrue(
                Web3Address.objects.filter(
                    chain="sol", normalized_address=self.sol_address, is_allowed=True
                ).exists()
            )

            f.seek(0)
            f.truncate()
            f.write(f"{self.evm_account.address}\n")
            f.flush()
            self.assertEqual(1, sync_web3_allowlist(f.name))

        self.assertFalse(
            Web3Address.objects.get(chain="sol", normalized_address=self.sol_address).is_allowed
        )

    def test_evm_and_solana_login_linking_and_admin_password_lock(self):
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )
        Web3Address.objects.create(
            chain="sol",
            address=self.sol_address,
            normalized_address=self.sol_address,
            is_allowed=True,
        )

        login_page = self.client.get(reverse("login"))
        self.assertContains(login_page, "js/web3.js")
        self.assertNotContains(login_page, "<script>")

        challenge_resp = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address.lower(), "purpose": "login"},
        )
        self.assertEqual(200, challenge_resp.status_code)
        challenge_data = challenge_resp.json()
        signed = self.evm_account.sign_message(encode_defunct(text=challenge_data["message"]))

        verify_resp = self._post_json(
            reverse("web3_verify"),
            {
                "challenge_id": challenge_data["challenge_id"],
                "signature": signed.signature.hex(),
                "next": "https://evil.example/phish",
            },
        )
        self.assertEqual(200, verify_resp.status_code)
        self.assertEqual(reverse("home"), verify_resp.json()["redirect_url"])

        # Replaying the same challenge after login fails (CSRF rotation + spent nonce guard).
        replay_resp = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": challenge_data["challenge_id"], "signature": signed.signature.hex()},
        )
        self.assertEqual(403, replay_resp.status_code)

        # Deactivated user cannot log in via Web3.
        web3_user = User.objects.get(pk=self.client.session["_auth_user_id"])
        self.client.logout()
        web3_user.deactivate()

        challenge_resp2 = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
        )
        signed2 = self.evm_account.sign_message(encode_defunct(text=challenge_resp2.json()["message"]))
        deactivated_verify = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": challenge_resp2.json()["challenge_id"], "signature": signed2.signature.hex()},
        )
        self.assertEqual(403, deactivated_verify.status_code)

        # Superuser linking Solana wallet disables password login.
        admin = User.objects.create_superuser(
            username="admin@example.com", email="admin@example.com", password="AdminPassword2026!"
        )
        self.client.force_login(admin)
        prefs_page = self.client.get(reverse("preferences"))
        self.assertContains(prefs_page, "js/web3.js")
        self.assertNotContains(prefs_page, "<script>")

        link_challenge = self._post_json(
            reverse("web3_challenge"),
            {"chain": "sol", "address": self.sol_address, "purpose": "link"},
        ).json()
        sol_sig = base64.b64encode(
            self.sol_key.sign(link_challenge["message"].encode("utf-8")).signature
        ).decode("ascii")
        link_verify = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": link_challenge["challenge_id"], "signature": sol_sig},
        )
        self.assertEqual(200, link_verify.status_code)

        self.client.logout()
        pw_attempt = self.client.post(
            reverse("login"), {"username": admin.username, "password": "AdminPassword2026!"}
        )
        self.assertEqual(403, pw_attempt.status_code)

    def test_challenge_enforces_domain_origin_client_and_user_binding(self):
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )

        # Cross-origin challenge request is rejected.
        cross_origin = self.client.post(
            reverse("web3_challenge"),
            data=json.dumps({"chain": "evm", "address": self.evm_account.address, "purpose": "login"}),
            content_type="application/json",
            HTTP_ORIGIN="https://evil.example",
        )
        self.assertEqual(403, cross_origin.status_code)

        # Visit login first so a real CSRF cookie is issued to self.client.
        self.client.get(reverse("login"))
        challenge_data = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
        ).json()
        self.assertIn("Domain: testserver", challenge_data["message"])
        self.assertIn("URI: http://testserver", challenge_data["message"])
        signed = self.evm_account.sign_message(encode_defunct(text=challenge_data["message"]))

        # Cross-host verification is rejected even when ALLOWED_HOSTS permits multiple hosts (or '*').
        with override_django_settings(ALLOWED_HOSTS=["testserver", "phish.example"]):
            wrong_host = self.client.post(
                reverse("web3_verify"),
                data=json.dumps({"challenge_id": challenge_data["challenge_id"], "signature": signed.signature.hex()}),
                content_type="application/json",
                HTTP_HOST="phish.example",
            )
        self.assertEqual(403, wrong_host.status_code)

        # Different client (different CSRF cookie binding) cannot redeem challenge.
        attacker_client = Client()
        attacker_client.get(reverse("login"))
        hijack_resp = attacker_client.post(
            reverse("web3_verify"),
            data=json.dumps({"challenge_id": challenge_data["challenge_id"], "signature": signed.signature.hex()}),
            content_type="application/json",
        )
        self.assertEqual(403, hijack_resp.status_code)

        # Link challenge bound to user A cannot be redeemed by user B.
        user_a = User.objects.create_user(username="a@example.com", password="PasswordA2026!")
        user_b = User.objects.create_user(username="b@example.com", password="PasswordB2026!")
        self.client.force_login(user_a)
        link_challenge = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address, "purpose": "link"},
        ).json()
        link_sig = self.evm_account.sign_message(encode_defunct(text=link_challenge["message"]))
        self.client.force_login(user_b)
        cross_user = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": link_challenge["challenge_id"], "signature": link_sig.signature.hex()},
        )
        self.assertEqual(403, cross_user.status_code)

    def test_allowlist_revocation_invalidates_sessions_and_tokens_and_deactivation_unlinks_wallets(self):
        other_evm = Account.create()
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write(f"{self.evm_account.address}\n{other_evm.address}\n")
            f.flush()
            sync_web3_allowlist(f.name)

            self.client.get(reverse("login"))
            challenge = self._post_json(
                reverse("web3_challenge"),
                {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
            ).json()
            sig = self.evm_account.sign_message(encode_defunct(text=challenge["message"]))
            verify_resp = self._post_json(
                reverse("web3_verify"),
                {"challenge_id": challenge["challenge_id"], "signature": sig.signature.hex()},
            )
            self.assertEqual(200, verify_resp.status_code)
            web3_user = User.objects.get(pk=self.client.session["_auth_user_id"])
            token = AuthToken.objects.create(user=web3_user, is_user_bound=True, projects_read=True)

            # Session and API token both work before allowlist removal.
            self.assertEqual(200, self.client.get(reverse("preferences")).status_code)
            api_before = self.client.get(
                "/api/canonical/0/projects/", HTTP_AUTHORIZATION=f"Bearer {token.token}"
            )
            self.assertEqual(200, api_before.status_code)

            # Remove self.evm_account from allowlist.txt and re-sync.
            f.seek(0)
            f.truncate()
            f.write(f"{other_evm.address}\n")
            f.flush()
            sync_web3_allowlist(f.name)

        # Active browser session and user-bound API token are immediately invalidated.
        self.assertEqual(302, self.client.get(reverse("preferences")).status_code)
        api_after = self.client.get(
            "/api/canonical/0/projects/", HTTP_AUTHORIZATION=f"Bearer {token.token}"
        )
        self.assertEqual(401, api_after.status_code)

        # Deactivating a Web3 user detaches linked Web3Address records.
        web3_user.deactivate()
        self.assertIsNone(Web3Address.objects.get(normalized_address=self.evm_account.address).user_id)

    def test_stateless_challenge_issues_zero_db_queries_and_prunes_expired_nonces(self):
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )
        expired_row = Web3LoginChallenge.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            purpose="login",
            nonce="expired-spent-nonce",
            message="old",
            expires_at=timezone.now() - timedelta(minutes=1),
            used_at=timezone.now() - timedelta(minutes=6),
        )

        self.client.get(reverse("login"))
        with self.assertNumQueries(0):
            challenge_resp = self._post_json(
                reverse("web3_challenge"),
                {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
            )
        self.assertEqual(200, challenge_resp.status_code)
        self.assertEqual(1, Web3LoginChallenge.objects.count())

        # Tampered challenge token is rejected without DB mutation.
        challenge_data = challenge_resp.json()
        tampered = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": challenge_data["challenge_id"] + "tamper", "signature": "0x00"},
        )
        self.assertEqual(400, tampered.status_code)

        # Valid redemption records the spent nonce and prunes expired spent rows.
        pre_login_csrf = self.client.cookies["csrftoken"].value
        sig = self.evm_account.sign_message(encode_defunct(text=challenge_data["message"]))
        verify_resp = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": challenge_data["challenge_id"], "signature": sig.signature.hex()},
        )
        self.assertEqual(200, verify_resp.status_code)
        self.assertFalse(Web3LoginChallenge.objects.filter(pk=expired_row.pk).exists())
        self.assertEqual(1, Web3LoginChallenge.objects.count())

        # Even if an attacker replays with the original pre-login cookie jar, the spent nonce rejects it.
        replay_client = Client()
        replay_client.cookies["csrftoken"] = pre_login_csrf
        nonce_replay = replay_client.post(
            reverse("web3_verify"),
            data=json.dumps({"challenge_id": challenge_data["challenge_id"], "signature": sig.signature.hex()}),
            content_type="application/json",
        )
        self.assertEqual(400, nonce_replay.status_code)

    def test_web3_only_mode_disables_all_password_flows_and_prevents_revoked_admin_deadlock(self):
        second_evm = Account.create()
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )
        Web3Address.objects.create(
            chain="evm",
            address=second_evm.address,
            normalized_address=second_evm.address,
            is_allowed=True,
        )

        # First Web3 login on an empty DB bootstraps a superuser and enables Web3-only mode.
        self.client.get(reverse("login"))
        c1 = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
        ).json()
        s1 = self.evm_account.sign_message(encode_defunct(text=c1["message"]))
        self.assertEqual(
            200,
            self._post_json(
                reverse("web3_verify"), {"challenge_id": c1["challenge_id"], "signature": s1.signature.hex()}
            ).status_code,
        )
        first_user = User.objects.get(pk=self.client.session["_auth_user_id"])
        self.assertTrue(first_user.is_superuser)
        self.assertNotContains(self.client.get(reverse("preferences")), reverse("change_password"))
        self.assertEqual(404, self.client.get(reverse("change_password")).status_code)

        # Second allowlisted wallet auto-creates a regular non-superuser account.
        self.client.logout()
        self.client.get(reverse("login"))
        c2 = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": second_evm.address, "purpose": "login"},
        ).json()
        s2 = second_evm.sign_message(encode_defunct(text=c2["message"]))
        self.assertEqual(
            200,
            self._post_json(
                reverse("web3_verify"), {"challenge_id": c2["challenge_id"], "signature": s2.signature.hex()}
            ).status_code,
        )
        second_user = User.objects.get(pk=self.client.session["_auth_user_id"])
        self.assertFalse(second_user.is_superuser)

        # While Web3-only mode is active, signup, request_reset_password, and reset_password are all blocked.
        member = User.objects.create_user(username="member@example.com", email="member@example.com", password="Pw1!")
        verification = EmailVerification.objects.create(user=member, email=member.email)
        get_settings()
        with override_settings(USER_REGISTRATION=CB_ANYBODY):
            self.assertEqual(404, self.client.get(reverse("signup")).status_code)
        self.assertEqual(404, self.client.get(reverse("request_reset_password")).status_code)
        self.assertEqual(
            404, self.client.get(reverse("reset_password", kwargs={"token": verification.token})).status_code
        )

        # Linking Web3 to a password superuser clears usable password while keeping current session active.
        first_user.deactivate()
        pw_admin = User.objects.create_superuser(
            username="pwadmin@example.com", email="pwadmin@example.com", password="AdminPassword2026!"
        )
        Web3Address.objects.create(
            chain="sol",
            address=self.sol_address,
            normalized_address=self.sol_address,
            is_allowed=True,
        )
        self.client.force_login(pw_admin)
        link_c = self._post_json(
            reverse("web3_challenge"), {"chain": "sol", "address": self.sol_address, "purpose": "link"}
        ).json()
        sol_sig = base64.b64encode(self.sol_key.sign(link_c["message"].encode("utf-8")).signature).decode("ascii")
        self.assertEqual(
            200,
            self._post_json(reverse("web3_verify"), {"challenge_id": link_c["challenge_id"], "signature": sol_sig})
            .status_code,
        )
        pw_admin.refresh_from_db()
        self.assertFalse(pw_admin.has_usable_password())
        self.assertEqual(200, self.client.get(reverse("preferences")).status_code)

        # If admin's sole wallet is marked is_allowed=False, Web3-only lock does not deadlock recovery.
        Web3Address.objects.filter(user=pw_admin).update(is_allowed=False)
        self.client.logout()
        self.assertContains(self.client.get(reverse("login")), 'name="username"')

    def test_malformed_json_types_and_oversized_inputs_are_rejected_without_500s(self):
        self.client.get(reverse("login"))
        for bad_payload in ["[]", "null", "123", '"hello"']:
            for url_name in ["web3_challenge", "web3_verify"]:
                resp = self.client.post(reverse(url_name), data=bad_payload, content_type="application/json")
                self.assertEqual(400, resp.status_code)

        # Oversized body and oversized Solana base58 address are rejected before base58 decoding.
        huge = self.client.post(
            reverse("web3_challenge"),
            data=json.dumps({"chain": "sol", "address": "1" * 20000}),
            content_type="application/json",
        )
        self.assertEqual(400, huge.status_code)

        non_str_addr = self._post_json(
            reverse("web3_challenge"), {"chain": "sol", "address": None, "purpose": "login"}
        )
        self.assertEqual(400, non_str_addr.status_code)

        sol_challenge = self._post_json(
            reverse("web3_challenge"), {"chain": "sol", "address": self.sol_address, "purpose": "login"}
        ).json()
        for bad_sig in [None, 123, [], "1" * 1000]:
            resp = self._post_json(
                reverse("web3_verify"),
                {"challenge_id": sol_challenge["challenge_id"], "signature": bad_sig},
            )
            self.assertEqual(403, resp.status_code)

        Web3Address.objects.create(
            chain="sol",
            address=self.sol_address,
            normalized_address=self.sol_address,
            is_allowed=True,
        )
        valid_sig = base64.b64encode(
            self.sol_key.sign(sol_challenge["message"].encode("utf-8")).signature
        ).decode("ascii")
        bad_next = self._post_json(
            reverse("web3_verify"),
            {"challenge_id": sol_challenge["challenge_id"], "signature": valid_sig, "next": 12345},
        )
        self.assertEqual(400, bad_next.status_code)

    def test_password_reset_does_not_enumerate_web3_linked_users_or_issue_tokens(self):
        user = User.objects.create_user(
            username="linked@example.com", email="linked@example.com", password="OldPassword2026!"
        )
        Web3Address.objects.create(
            user=user,
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )

        resp = self.client.post(reverse("request_reset_password"), {"email": user.email})
        self.assertEqual(200, resp.status_code)
        self.assertNotContains(resp, "web3")
        self.assertFalse(EmailVerification.objects.filter(user=user).exists())

    def test_non_superuser_web3_account_is_protected_after_email_edit_and_in_cli_commands(self):
        admin = User.objects.create_superuser(
            username="pwadmin@example.com", email="pwadmin@example.com", password="AdminPassword2026!"
        )
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )

        # Auto-created non-superuser Web3 account defaults send_email_alerts to False.
        self.client.get(reverse("login"))
        challenge = self._post_json(
            reverse("web3_challenge"),
            {"chain": "evm", "address": self.evm_account.address, "purpose": "login"},
        ).json()
        sig = self.evm_account.sign_message(encode_defunct(text=challenge["message"]))
        self.assertEqual(
            200,
            self._post_json(
                reverse("web3_verify"), {"challenge_id": challenge["challenge_id"], "signature": sig.signature.hex()}
            ).status_code,
        )
        member = User.objects.get(pk=self.client.session["_auth_user_id"])
        self.assertFalse(member.is_superuser)
        self.assertFalse(member.send_email_alerts)
        self.client.logout()

        # Admin assigns an email to the non-superuser Web3 account via user_edit.
        self.client.force_login(admin)
        self.assertEqual(
            302,
            self.client.post(
                reverse("user_edit", kwargs={"user_pk": member.pk}),
                {"username": "wallet-member@example.com"},
            ).status_code,
        )
        self.client.logout()
        member.refresh_from_db()

        # Even before admin links Web3, this Web3-linked member cannot redeem reset tokens or CLI password links.
        token = EmailVerification.objects.create(user=member, email=member.username)
        self.assertEqual(
            404,
            self.client.get(reverse("reset_password", kwargs={"token": token.token})).status_code,
        )
        with self.assertRaises(CommandError):
            call_command("create_set_password_link", member.username)
        with self.assertRaises(CommandError):
            call_command("send_welcome_email", email=member.email, reason="Test")

    def test_sync_web3_allowlist_rejects_missing_or_empty_files_unless_explicit(self):
        Web3Address.objects.create(
            chain="evm",
            address=self.evm_account.address,
            normalized_address=self.evm_account.address,
            is_allowed=True,
        )

        with self.assertRaises(CommandError):
            call_command("sync_web3_allowlist", path="/nonexistent/allowlist.txt")
        self.assertTrue(Web3Address.objects.get(normalized_address=self.evm_account.address).is_allowed)

        with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
            f.write("# only comments\n\n")
            f.flush()
            with self.assertRaises(CommandError):
                call_command("sync_web3_allowlist", path=f.name)
            self.assertTrue(Web3Address.objects.get(normalized_address=self.evm_account.address).is_allowed)

            call_command("sync_web3_allowlist", path=f.name, allow_empty=True, stdout=StringIO())
            self.assertFalse(Web3Address.objects.get(normalized_address=self.evm_account.address).is_allowed)
