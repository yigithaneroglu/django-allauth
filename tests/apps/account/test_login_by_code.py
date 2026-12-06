from http import HTTPStatus
from unittest.mock import ANY, patch

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.urls import reverse

import pytest

from allauth import app_settings as allauth_settings
from allauth.account.authentication import get_authentication_records
from allauth.account.checks import settings_check
from allauth.account.forms import SignupForm
from allauth.account.internal.stagekit import LOGIN_SESSION_KEY
from allauth.account.models import EmailAddress
from allauth.account.stages import LoginByCodeStage


@pytest.fixture
def get_expected_login_code():
    def f(client):
        return client.session[LOGIN_SESSION_KEY]["state"]["stages"][
            LoginByCodeStage.key
        ]["data"]["code"]

    return f


@pytest.fixture
def request_login_by_code(mailoutbox, get_expected_login_code):
    def f(client, email):
        resp = client.get(f"{reverse('account_request_login_code')}?next=/foo")
        assert resp.status_code == HTTPStatus.OK
        assert b'value="/foo"' in resp.content
        resp = client.post(
            reverse("account_request_login_code"), data={"email": email, "next": "/foo"}
        )
        assert resp.status_code == HTTPStatus.FOUND
        assert (
            resp["location"] == f"{reverse('account_confirm_login_code')}?next=%2Ffoo"
        )
        assert len(mailoutbox) == 1
        code = get_expected_login_code(client)
        assert len(code) == 9
        assert code in mailoutbox[0].body
        return code

    return f


def test_login_by_code(client, user, request_login_by_code):
    code = request_login_by_code(client, user.email)
    code_with_ws = f" {code[0:3]} {code[3:]}"
    resp = client.post(
        reverse("account_confirm_login_code"),
        data={"code": code_with_ws, "next": "/foo"},
    )
    assert resp.status_code == HTTPStatus.FOUND
    assert LOGIN_SESSION_KEY not in client.session
    assert resp["location"] == "/foo"
    assert get_authentication_records(resp.wsgi_request, user)[-1] == {
        "method": "code",
        "email": user.email,
        "at": ANY,
    }


@pytest.mark.parametrize(
    "account", ["new", "existing", "created_after_request", "inactive"]
)
def test_login_by_code_auto_signup(
    client, db, settings, user_factory, request_login_by_code, mailoutbox, account
):
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = True
    settings.ACCOUNT_PREVENT_ENUMERATION = False
    settings.ACCOUNT_SIGNUP_FIELDS = ["email*"]
    settings.ACCOUNT_EMAIL_VERIFICATION = "mandatory"
    email = "test@example.org"
    if account in ("existing", "inactive"):
        user_factory(email=email, is_active=account == "existing")
    code = request_login_by_code(client, email)
    if account in ("new", "created_after_request"):
        assert not EmailAddress.objects.filter(email=email).exists()
    if account == "created_after_request":
        user_factory(email=email)

    resp = client.post(
        reverse("account_confirm_login_code"), data={"code": code, "next": "/foo"}
    )
    address = EmailAddress.objects.get(email=email)
    assert address.verified
    assert len(mailoutbox) == 1
    assert LOGIN_SESSION_KEY not in client.session
    if account == "inactive":
        assert resp.url == reverse("account_inactive")
        assert "_auth_user_id" not in client.session
    else:
        assert resp.url == "/foo"
        assert client.session["_auth_user_id"] == str(address.user_id)
        assert address.user.has_usable_password() == (account != "new")


def test_login_by_code_auto_signup_requires_unique_email(settings):
    settings.ACCOUNT_LOGIN_METHODS = {"username"}
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = True
    settings.ACCOUNT_UNIQUE_EMAIL = False
    assert any(
        check.msg == "Using email as a login method requires ACCOUNT_UNIQUE_EMAIL"
        for check in settings_check(None)
    )


def test_login_by_code_auto_signup_email_reassigned(
    client, user, user_factory, request_login_by_code, settings
):
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = True
    email = user.email
    code = request_login_by_code(client, email)
    EmailAddress.objects.filter(user=user, email=email).delete()
    user.email = "changed@example.org"
    user.save(update_fields=["email"])
    user_factory(email=email)

    resp = client.post(reverse("account_confirm_login_code"), data={"code": code})
    assert resp.url == reverse("account_login")
    assert "_auth_user_id" not in client.session
    assert LOGIN_SESSION_KEY not in client.session


def test_login_by_code_auto_signup_mfa(
    client, settings, user_factory, request_login_by_code
):
    if not allauth_settings.MFA_ENABLED:
        pytest.skip("MFA is not enabled")
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = True
    user = user_factory(with_totp=True)
    code = request_login_by_code(client, user.email)
    resp = client.post(reverse("account_confirm_login_code"), data={"code": code})
    assert resp.url == reverse("mfa_authenticate")
    assert "_auth_user_id" not in client.session


class RejectingSignupForm(SignupForm):
    def clean(self):
        raise ValidationError("Signup rejected.")


@pytest.mark.parametrize(
    "blocked_by", ["required_field", "custom_validation", "closed"]
)
def test_login_by_code_auto_signup_falls_back_to_signup(
    client, db, settings, request_login_by_code, blocked_by
):
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = True
    settings.ACCOUNT_SIGNUP_FIELDS = ["email*"]
    if blocked_by == "required_field":
        settings.ACCOUNT_SIGNUP_FIELDS += ["password1*"]
    elif blocked_by == "custom_validation":
        settings.ACCOUNT_FORMS = {"signup": f"{__name__}.RejectingSignupForm"}

    code = request_login_by_code(client, "test@example.org")
    with patch(
        "allauth.account.adapter.DefaultAccountAdapter.is_open_for_signup",
        return_value=blocked_by != "closed",
    ):
        resp = client.post(reverse("account_confirm_login_code"), data={"code": code})
    assert resp.url == reverse("account_signup")
    assert not get_user_model().objects.exists()
    assert LOGIN_SESSION_KEY not in client.session


def test_login_by_code_resend_limited(
    client, user, request_login_by_code, settings, get_expected_login_code
):
    settings.ACCOUNT_LOGIN_BY_CODE_SUPPORTS_RESEND = 2
    code = request_login_by_code(client, user.email)
    for i in range(3):
        resp = client.post(
            reverse("account_confirm_login_code"), data={"action": "resend"}
        )

        assert resp.status_code == (
            # Form error if resend not possible
            HTTPStatus.OK
            if i == 2
            # If resend allowed, the resend form is valid and results in a redirect.
            else HTTPStatus.FOUND
        )
        new_code = get_expected_login_code(client)
        if i == 2:
            assert new_code == code
        else:
            assert new_code != code
            code = new_code


def test_login_by_code_resend_uses_new_code(
    client, user, request_login_by_code, settings, get_expected_login_code
):
    settings.ACCOUNT_LOGIN_BY_CODE_SUPPORTS_RESEND = 2
    code = request_login_by_code(client, user.email)
    resp = client.post(reverse("account_confirm_login_code"), data={"action": "resend"})
    assert resp.status_code == HTTPStatus.FOUND
    assert resp["location"] == reverse("account_confirm_login_code")
    new_code = get_expected_login_code(client)
    assert new_code != code
    resp = client.post(reverse("account_confirm_login_code"), data={"code": new_code})
    assert resp.status_code == HTTPStatus.FOUND
    assert resp["location"] == settings.LOGIN_REDIRECT_URL


@pytest.mark.parametrize("auto_signup", [False, True])
def test_login_by_code_max_attempts(
    client, user, request_login_by_code, settings, auto_signup
):
    settings.ACCOUNT_LOGIN_BY_CODE_AUTO_SIGNUP = auto_signup
    settings.ACCOUNT_LOGIN_BY_CODE_MAX_ATTEMPTS = 2
    request_login_by_code(client, user.email)
    for i in range(3):
        with patch(
            "allauth.account.signals.login_code_rejected"
        ) as code_rejected_signal:
            resp = client.post(
                reverse("account_confirm_login_code"), data={"code": "wrong"}
            )
            if i >= 1:
                assert resp.status_code == HTTPStatus.FOUND
                assert resp["location"] == reverse("account_request_login_code")
                assert LOGIN_SESSION_KEY not in client.session
            else:
                assert resp.status_code == HTTPStatus.OK
                assert LOGIN_SESSION_KEY in client.session
                assert resp.context["form"].errors == {"code": ["Incorrect code."]}

            signal_called = i <= 1
            assert code_rejected_signal.send.called == signal_called
            if signal_called:
                signal_kwargs = code_rejected_signal.send.call_args[1]
                assert signal_kwargs["user"] == user
                assert signal_kwargs["last_attempt"] == (i == 1)


def test_login_by_code_unknown_user(mailoutbox, client, db):
    resp = client.post(
        reverse("account_request_login_code"),
        data={"email": "unknown@email.org"},
    )
    assert resp.status_code == HTTPStatus.FOUND
    assert resp["location"] == reverse("account_confirm_login_code")
    resp = client.post(reverse("account_confirm_login_code"), data={"code": "123456"})


@pytest.mark.parametrize(
    "setting,code_required",
    [
        (True, True),
        ({"password"}, True),
        ({"socialaccount"}, False),
    ],
)
def test_login_by_code_required(
    client, settings, user_factory, password_factory, setting, code_required
):
    password = password_factory()
    user = user_factory(password=password, email_verified=False)
    email_address = EmailAddress.objects.get(email=user.email)
    assert not email_address.verified
    settings.ACCOUNT_LOGIN_BY_CODE_REQUIRED = setting
    resp = client.post(
        reverse("account_login"),
        data={"login": user.username, "password": password},
    )
    assert resp.status_code == HTTPStatus.FOUND
    if code_required:
        assert resp["location"] == reverse("account_confirm_login_code")
        code = client.session[LOGIN_SESSION_KEY]["state"]["stages"][
            LoginByCodeStage.key
        ]["data"]["code"]
        resp = client.get(
            reverse("account_confirm_login_code"),
            data={"login": user.username, "password": password},
        )
        assert resp.status_code == HTTPStatus.OK
        resp = client.post(reverse("account_confirm_login_code"), data={"code": code})
        email_address.refresh_from_db()
        assert email_address.verified
    assert resp["location"] == settings.LOGIN_REDIRECT_URL


def test_login_by_code_redirect(client, user, request_login_by_code):
    request_login_by_code(client, user.email)
    resp = client.get(reverse("account_login"))
    assert resp["location"] == reverse("account_confirm_login_code")


@pytest.mark.parametrize("action", ["", "trust"])
def test_trust_flow(
    client,
    user,
    user_password,
    settings_impacting_urls,
    action,
    settings,
):
    if not allauth_settings.MFA_ENABLED:
        return

    with settings_impacting_urls(
        ACCOUNT_LOGIN_BY_CODE_TRUST_ENABLED=True, ACCOUNT_LOGIN_BY_CODE_REQUIRED=True
    ):
        # Login
        resp = client.post(
            reverse("account_login"),
            {"login": user.username, "password": user_password},
        )
        assert resp.status_code == HTTPStatus.FOUND
        assert resp["location"] == reverse("account_confirm_login_code")

        code = client.session[LOGIN_SESSION_KEY]["state"]["stages"][
            LoginByCodeStage.key
        ]["data"]["code"]

        # Enter code
        resp = client.post(reverse("account_confirm_login_code"), data={"code": code})
        assert resp.status_code == HTTPStatus.FOUND
        assert resp["location"] == reverse("mfa_trust")

        # Indicate trust
        resp = client.post(
            reverse("mfa_trust"),
            {"action": action},
        )
        assert resp["location"] == settings.LOGIN_REDIRECT_URL

        # Sign out
        resp = client.post(
            reverse("account_logout"),
        )
        assert resp.status_code == HTTPStatus.FOUND

        # Sign in
        resp = client.post(
            reverse("account_login"),
            {"login": user.username, "password": user_password},
        )
        assert resp.status_code == HTTPStatus.FOUND
        assert resp["location"] == (
            settings.LOGIN_REDIRECT_URL
            if action == "trust"
            else reverse("account_confirm_login_code")
        )


def test_trust_while_already_register(
    client, user, user_password, settings_impacting_urls, settings, mailoutbox
):
    if not allauth_settings.MFA_ENABLED:
        return

    with settings_impacting_urls(
        ACCOUNT_SIGNUP_FIELDS=["email*", "password*"],
        ACCOUNT_LOGIN_BY_CODE_TRUST_ENABLED=True,
        ACCOUNT_LOGIN_BY_CODE_REQUIRED=True,
        ACCOUNT_PREVENT_ENUMERATION=True,
        ACCOUNT_EMAIL_VERIFICATION="mandatory",
    ):
        resp = client.post(
            reverse("account_signup"),
            {"email": user.email, "password": user_password},
        )
        assert resp.status_code == HTTPStatus.FOUND
        assert resp["location"] == reverse("account_confirm_login_code")
        assert mailoutbox[0].subject == "[example.com] Account Already Exists"
