# Copyright 2019-2026 The Wazo Authors  (see the AUTHORS file)
# SPDX-License-Identifier: GPL-3.0-or-later

from collections import OrderedDict
from unittest import TestCase
from unittest.mock import Mock, patch
from unittest.mock import sentinel as s

from hamcrest import assert_that, calling, contains_exactly, has_entries
from wazo_test_helpers.hamcrest.raises import raises

from wazo_auth import exceptions
from wazo_auth.plugins.idp.ldap import LDAPIDP
from wazo_auth.plugins.idp.native import NativeIDP
from wazo_auth.plugins.idp.refresh_token import RefreshTokenIDP
from wazo_auth.plugins.idp.saml import SAMLIDP
from wazo_auth.services.saml import SAMLService
from wazo_auth.services.tenant import TenantService
from wazo_auth.services.token import TokenService
from wazo_auth.services.user import UserService

from ..authentication import AuthenticationService


class TestAuthenticationService(TestCase):
    def setUp(self):
        self.dao = Mock()
        self.saml_service = Mock(SAMLService)
        self.tenant_service = Mock(TenantService)
        self.user_service = Mock(UserService)
        self.token_service = Mock(TokenService)
        self.wazo_user_backend = Mock()
        self.ldap_user_backend = Mock()
        self.backends = {
            'wazo_user': Mock(obj=self.wazo_user_backend),
            'ldap_user': Mock(obj=self.ldap_user_backend),
        }

        saml_idp = SAMLIDP()
        saml_idp.load(
            {
                'backends': self.backends,
                'saml_service': self.saml_service,
            }
        )
        ldap_idp = LDAPIDP()
        ldap_idp.load(
            {
                'backends': self.backends,
            }
        )
        self.idp_plugins = OrderedDict(
            [
                ('saml', Mock(obj=saml_idp)),
                ('ldap', Mock(obj=ldap_idp)),
            ]
        )
        self.native_idp = NativeIDP()
        self.native_idp.load(
            {
                'user_service': self.user_service,
                'tenant_service': self.tenant_service,
                'backends': self.backends,
            }
        )

        self.refresh_token_idp = RefreshTokenIDP()
        self.refresh_token_idp.load(
            {
                'backends': self.backends,
                'idp_plugins': self.idp_plugins,
                'native_idp': self.native_idp,
                'user_service': self.user_service,
                'tenant_service': self.tenant_service,
                'token_service': self.token_service,
            }
        )

        self.service = AuthenticationService(
            self.dao,
            self.tenant_service,
            self.idp_plugins,
            self.native_idp,
            self.refresh_token_idp,
        )

    def set_authorized_authentication_method(self, login, method):
        user = Mock(authentication_method=method)
        results = {login: user}
        self.dao.user.get_user_by_login.side_effect = results.get
        self.user_service.get_user_by_login.side_effect = results.get

    def test_verify_auth_refresh_token(self):
        self.set_authorized_authentication_method(s.original_login, 'native')
        args = {'refresh_token': s.refresh_token, 'client_id': s.client_id}

        with patch.object(self.refresh_token_idp, 'verify_auth') as verify_auth:
            verify_auth.return_value = (
                self.wazo_user_backend,
                s.original_login,
            )
            result = self.service.verify_auth(args)

        assert_that(result, contains_exactly(self.wazo_user_backend, s.original_login))
        assert_that(args, has_entries(login=s.original_login))

    def test_verify_auth_refresh_token_user_deleted(self):
        args = {'refresh_token': s.refresh_token, 'client_id': s.client_id}

        with patch.object(self.refresh_token_idp, 'verify_auth') as verify_auth:
            verify_auth.side_effect = exceptions.UnknownLoginException(s.original_login)
            assert_that(
                calling(self.service.verify_auth).with_args(args),
                raises(exceptions.UnknownLoginException),
            )

    def test_verify_auth_refresh_token_no_refresh_token(self):
        args = {'refresh_token': s.refresh_token, 'client_id': s.client_id}

        with patch.object(self.refresh_token_idp, 'verify_auth') as verify_auth:
            verify_auth.side_effect = exceptions.UnknownRefreshToken(s.client_id)
            assert_that(
                calling(self.service.verify_auth).with_args(args),
                raises(exceptions.UnknownRefreshToken),
            )

    def test_verify_auth_with_login_password_native(self):
        self.set_authorized_authentication_method(s.login, 'native')
        args = {'login': s.login, 'password': s.password}

        self.wazo_user_backend.verify_password.return_value = True
        self.user_service.get_user_by_login.return_value.authentication_method = (
            'native'
        )
        result = self.service.verify_auth(args)

        assert_that(result, contains_exactly(self.wazo_user_backend, s.login))

    def test_verify_auth_with_login_password_tenant_default_method(self):
        self.set_authorized_authentication_method(s.login, 'default')
        self.tenant_service.get_default_authentication_method.return_value = 'native'
        args = {'login': s.login, 'password': s.password}

        self.wazo_user_backend.verify_password.return_value = True
        result = self.service.verify_auth(args)

        assert_that(result, contains_exactly(self.wazo_user_backend, s.login))

    def test_verify_auth_with_login_password_native_wrong_credentials(self):
        self.set_authorized_authentication_method(s.login, 'native')
        args = {'login': s.login, 'password': s.password}

        self.wazo_user_backend.verify_password.return_value = False
        self.user_service.get_user_by_login.return_value.authentication_method = (
            'native'
        )
        assert_that(
            calling(self.service.verify_auth).with_args(args),
            raises(exceptions.InvalidUsernamePassword),
        )

    def test_verify_auth_with_login_password_ldap(self):
        self.set_authorized_authentication_method(s.login, 'ldap')
        args = {'login': s.login, 'password': s.password, 'domain_name': s.domain_name}

        def verify_password_mock(login, password, args):
            args['user_email'] = s.login
            return True

        self.ldap_user_backend.verify_password.side_effect = verify_password_mock
        result = self.service.verify_auth(args)

        assert_that(result, contains_exactly(self.ldap_user_backend, s.login))

    def test_verify_auth_with_login_password_ldap_wrong_credentials(self):
        self.set_authorized_authentication_method(s.login, 'ldap')
        args = {'login': s.login, 'password': s.password, 'domain_name': s.domain_name}

        self.ldap_user_backend.verify_password.return_value = False
        assert_that(
            calling(self.service.verify_auth).with_args(args),
            raises(exceptions.InvalidUsernamePassword),
        )

    def test_verify_auth_with_login_password_saml(self):
        self.set_authorized_authentication_method(s.login, 'saml')
        args = {'login': s.login, 'password': s.password}  # no saml_session_id

        self.ldap_user_backend.verify_password.return_value = True

        assert_that(
            calling(self.service.verify_auth).with_args(args),
            raises(exceptions.UnauthorizedAuthenticationMethod),
        )

    def test_verify_auth_saml_no_saml_session_id(self):
        self.saml_service.get_user_login.return_value = None
        args = {'saml_session_id': s.saml_session_id}

        assert_that(
            calling(self.service.verify_auth).with_args(args),
            raises(exceptions.NoMatchingSAMLSession),
        )

    def test_verify_auth_saml(self):
        self.saml_service.get_user_login.return_value = s.login
        self.set_authorized_authentication_method(s.login, 'saml')
        args = {'saml_session_id': s.saml_session_id}

        result = self.service.verify_auth(args)

        assert_that(result, contains_exactly(self.wazo_user_backend, s.login))
        assert_that(args, has_entries(login=s.login))

    def test_verify_auth_saml_not_authorized(self):
        self.saml_service.get_user_login.return_value = s.login
        self.set_authorized_authentication_method(s.login, 'native')
        args = {'saml_session_id': s.saml_session_id}

        assert_that(
            calling(self.service.verify_auth).with_args(args),
            raises(exceptions.UnauthorizedAuthenticationMethod),
        )
