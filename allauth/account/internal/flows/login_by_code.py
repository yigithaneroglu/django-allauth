from __future__ import annotations

from django.contrib.auth import REDIRECT_FIELD_NAME
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.http import HttpRequest

from allauth.account import app_settings, signals
from allauth.account.adapter import get_adapter
from allauth.account.internal.flows._authenticate_by_code import (
    BaseConfirmAuthenticationCodeProcess,
)
from allauth.account.internal.flows.email_verification import verify_email_indirectly
from allauth.account.internal.flows.login import perform_login, record_authentication
from allauth.account.internal.flows.phone_verification import verify_phone_indirectly
from allauth.account.internal.flows.signup import complete_signup
from allauth.account.internal.stagekit import clear_login, stash_login
from allauth.account.internal.userkit import filter_users_by_email
from allauth.account.models import EmailAddress, Login
from allauth.account.stages import LoginByCodeStage, LoginStageController
from allauth.core import ratelimit
from allauth.core.internal.httpkit import headed_redirect_response
from allauth.utils import get_form_class


LOGIN_CODE_STATE_KEY = "login_code"


class LoginCodeVerificationProcess(BaseConfirmAuthenticationCodeProcess):
    def __init__(self, stage) -> None:
        self.stage = stage
        self.request = stage.request
        self.send_code_to_unknown_email = stage.state.get("auto_signup", False)
        super().__init__(
            state=stage.state,
            timeout=app_settings.LOGIN_BY_CODE_TIMEOUT,
            max_attempts=app_settings.LOGIN_BY_CODE_MAX_ATTEMPTS,
            user=stage.login.user,
        )

    def finish(self, redirect_url: str | None):
        email = self.state.get("email")
        phone = self.state.get("phone")
        user = self.user
        if self.send_code_to_unknown_email and email:
            self.abort()
            users = filter_users_by_email(email, prefer_verified=True, for_login=True)
            # A code issued for an existing account must not authenticate a
            # different account or recreate a deleted account.
            if user is not None and (len(users) != 1 or users[0] != user):
                return headed_redirect_response("account_login")
            if not users:
                return self._signup(email, redirect_url)
            if len(users) != 1:
                return headed_redirect_response("account_login")
            user = users[0]
            if not user.is_active:
                return get_adapter().respond_user_inactive(self.request, user)
        assert user  # nosec
        record_authentication(
            self.request, user, method="code", email=email, phone=phone
        )
        if email:
            verify_email_indirectly(self.request, user, email)
        if phone:
            verify_phone_indirectly(self.request, user, phone)
        if self.state["initiated_by_user"]:
            # Just requesting a login code does is not considered to be a real login,
            # yet, is needed in order to make the stage machinery work. Now that we've
            # completed the code, let's start a real login.
            login = Login(
                user=user,
                redirect_url=redirect_url,
                email=email,
            )
            return perform_login(self.request, login)
        else:
            return self.stage.exit()

    def _signup(self, email: str, redirect_url: str | None):
        from allauth.account.forms import SignupForm

        request = self.request
        if get_adapter().is_open_for_signup(request):
            limited = ratelimit.consume_or_429(request, action="signup")
            if limited:
                return limited
            form_class = get_form_class(app_settings.FORMS, "signup", SignupForm)
            form = form_class(data={"email": email})
            if (
                form.is_valid()
                and form.cleaned_data.get("email") == email
                and not form.account_already_exists
            ):
                try:
                    with transaction.atomic():
                        user, response = form.try_save(request)
                        if response:
                            return response
                        if not verify_email_indirectly(request, user, email):
                            raise ValidationError("Email could not be verified.")
                except ValidationError:
                    pass
                except IntegrityError:
                    # Only fall back when a concurrent signup has claimed the
                    # verified email address.
                    if not EmailAddress.objects.filter(
                        email=email, verified=True
                    ).exists():
                        raise
                else:
                    record_authentication(request, user, method="code", email=email)
                    return complete_signup(
                        request, user=user, redirect_url=redirect_url
                    )
        query = {REDIRECT_FIELD_NAME: redirect_url} if redirect_url else None
        return headed_redirect_response("account_signup", query=query)

    def record_invalid_attempt(self) -> bool:
        has_attempts_left = super().record_invalid_attempt()
        if self.user:
            signals.login_code_rejected.send(
                sender=LoginCodeVerificationProcess,
                request=self.request,
                user=self.user,
                last_attempt=not has_attempts_left,
            )
        return has_attempts_left

    def abort(self) -> None:
        clear_login(self.request)

    def persist(self) -> None:
        stash_login(self.request, self.stage.login)

    @classmethod
    def initiate(
        cls,
        *,
        request: HttpRequest,
        user,
        email: str | None = None,
        phone: str | None = None,
        stage=None,
    ) -> LoginCodeVerificationProcess:
        initial_state = cls.initial_state(user=user, email=email, phone=phone)
        initial_state["initiated_by_user"] = stage is None
        if not stage:
            if email and not phone and app_settings.LOGIN_BY_CODE_AUTO_SIGNUP:
                initial_state["auto_signup"] = True
            login = Login(user=user, email=email)
            login.state["stages"] = {"current": "login_by_code"}
            stage = LoginByCodeStage(
                LoginStageController(request, login), request, login
            )
        stage.state.update(initial_state)
        process = LoginCodeVerificationProcess(stage=stage)
        process.send()
        process.persist()
        return process

    @classmethod
    def resume(cls, stage):
        process = LoginCodeVerificationProcess(stage=stage)
        return process.abort_if_invalid()
