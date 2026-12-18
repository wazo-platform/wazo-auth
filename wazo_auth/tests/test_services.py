# Copyright 2017-2026 The Wazo Authors  (see the AUTHORS file)
# SPDX-License-Identifier: GPL-3.0-or-later

from unittest import TestCase
from unittest.mock import Mock, patch
from unittest.mock import sentinel as s

from hamcrest import (
    assert_that,
    calling,
    contains_exactly,
    equal_to,
    has_entries,
    not_,
    raises,
)
from wazo_bus.resources.auth.events import (
    ExternalAuthAddedEvent,
    ExternalAuthDeletedEvent,
    ExternalAuthUpdatedEvent,
    RefreshTokenDeletedEvent,
    SessionDeletedEvent,
)
from xivo.mallow import fields

from wazo_auth.config import _DEFAULT_CONFIG
from wazo_auth.services.tenant import TenantService

from .. import exceptions, services
from ..bus import BusPublisher
from ..database import queries
from ..database.queries import (
    address,
    domain,
    email,
    external_auth,
    group,
    ldap_config,
    policy,
    refresh_token,
    saml_config,
    saml_pysaml2_cache,
    saml_session,
    session,
    tenant,
    token,
    user,
)
from ..schemas import BaseSchema


class BaseServiceTestCase(TestCase):
    def setUp(self):
        self.top_tenant_uuid = 'c699f101-2c71-4069-85da-e1ca7f680393'

        self.address_dao = Mock(address.AddressDAO)
        self.domain_dao = Mock(domain.DomainDAO)
        self.email_dao = Mock(email.EmailDAO)
        self.external_auth_dao = Mock(external_auth.ExternalAuthDAO)
        self.group_dao = Mock(group.GroupDAO)
        self.ldap_config_dao = Mock(ldap_config.LDAPConfigDAO)
        self.policy_dao = Mock(policy.PolicyDAO)
        self.refresh_token_dao = Mock(refresh_token.RefreshTokenDAO)
        self.saml_config_dao = Mock(saml_config.SAMLConfigDAO)
        self.saml_session_dao = Mock(saml_session.SAMLSessionDAO)
        self.saml_pysaml2_cache = Mock(saml_pysaml2_cache.SAMLPysaml2CacheDAO)
        self.session_dao = Mock(session.SessionDAO)
        self.tenant_dao = Mock(tenant.TenantDAO)
        self.token_dao = Mock(token.TokenDAO)
        self.user_dao = Mock(user.UserDAO)
        self.encrypter = Mock(services.PasswordEncrypter)
        self.encrypter._salt_len = 32
        self.encrypter.encrypt_password.return_value = s.salt, s.hash_

        self.tenant_dao.find_top_tenant.return_value = self.top_tenant_uuid

        self.dao = queries.DAO(
            address=self.address_dao,
            domain=self.domain_dao,
            email=self.email_dao,
            external_auth=self.external_auth_dao,
            group=self.group_dao,
            ldap_config=self.ldap_config_dao,
            policy=self.policy_dao,
            refresh_token=self.refresh_token_dao,
            saml_config=self.saml_config_dao,
            saml_session=self.saml_session_dao,
            saml_pysaml2_cache=self.saml_pysaml2_cache,
            session=self.session_dao,
            tenant=self.tenant_dao,
            token=self.token_dao,
            user=self.user_dao,
        )
        self.all_users_policies = Mock()


class TestExternalAuthService(BaseServiceTestCase):
    class Auth1SafeFields(BaseSchema):
        scope = fields.List(fields.String)

    def setUp(self):
        super().setUp()
        self.bus_publisher = Mock(BusPublisher)
        self.service = services.ExternalAuthService(
            self.dao, _DEFAULT_CONFIG, self.bus_publisher
        )

    def test_list_does_not_enable_external_auth_types(self):
        self.external_auth_dao.list_.return_value = []

        self.service.list_(s.user_uuid)

        self.external_auth_dao.list_.assert_called_once_with(s.user_uuid)
        self.external_auth_dao.enable_all.assert_not_called()

    def test_count_does_not_enable_external_auth_types(self):
        self.service.count(s.user_uuid)

        self.external_auth_dao.count.assert_called_once_with(s.user_uuid)
        self.external_auth_dao.enable_all.assert_not_called()

    def test_list_connected_users_does_not_enable_external_auth_types(self):
        self.service.list_connected_users('mobile')

        self.external_auth_dao.list_connected_users.assert_called_once_with('mobile')
        self.external_auth_dao.enable_all.assert_not_called()

    def test_count_connected_users_does_not_enable_external_auth_types(self):
        self.service.count_connected_users('mobile')

        self.external_auth_dao.count_connected_users.assert_called_once_with('mobile')
        self.external_auth_dao.enable_all.assert_not_called()

    def test_create_config_publishes_added_event(self):
        self.service.create_config(s.auth_type, s.data, s.tenant_uuid)

        self.external_auth_dao.create_config.assert_called_once_with(
            s.auth_type, s.data, s.tenant_uuid
        )
        self.bus_publisher.publish.assert_called_once_with(
            ExternalAuthAddedEvent(s.auth_type, s.tenant_uuid)
        )

    def test_update_config_publishes_updated_event(self):
        self.service.update_config(s.auth_type, s.data, s.tenant_uuid)

        self.external_auth_dao.update_config.assert_called_once_with(
            s.auth_type, s.data, s.tenant_uuid
        )
        self.bus_publisher.publish.assert_called_once_with(
            ExternalAuthUpdatedEvent(s.auth_type, s.tenant_uuid)
        )

    def test_delete_config_publishes_deleted_event(self):
        self.service.delete_config(s.auth_type, s.tenant_uuid)

        self.external_auth_dao.delete_config.assert_called_once_with(
            s.auth_type, s.tenant_uuid
        )
        self.bus_publisher.publish.assert_called_once_with(
            ExternalAuthDeletedEvent(s.auth_type, s.tenant_uuid)
        )

    def test_list_external_auth(self):
        # No safe model registered for any auth type
        self.external_auth_dao.list_.return_value = [
            {
                'type': 'auth_1',
                'data': {'scope': ['scope'], 'token': 'supersecret'},
                'enabled': True,
            },
            {
                'type': 'auth_2',
                'data': {'scope': ['one', 'two', 42], 'password': 'l337'},
                'enabled': True,
            },
        ]

        result = self.service.list_(s.user_uuid)
        assert_that(
            result,
            contains_exactly(
                {'type': 'auth_1', 'data': {}, 'enabled': True},
                {'type': 'auth_2', 'data': {}, 'enabled': True},
            ),
        )

        # With a safe model for auth_1
        self.service.register_safe_auth_model('auth_1', self.Auth1SafeFields)
        result = self.service.list_(s.user_uuid)
        assert_that(
            result,
            contains_exactly(
                {'type': 'auth_1', 'data': {'scope': ['scope']}, 'enabled': True},
                {'type': 'auth_2', 'data': {}, 'enabled': True},
            ),
        )

        # With data not matching the model fallback to {}
        self.external_auth_dao.list_.return_value = [
            {
                'type': 'auth_1',
                'data': {'scope': 42, 'token': 'supersecret'},
                'enabled': True,
            },
            {
                'type': 'auth_2',
                'data': {'scope': ['one', 'two', 42], 'password': 'l337'},
                'enabled': True,
            },
        ]
        result = self.service.list_(s.user_uuid)
        assert_that(
            result,
            contains_exactly(
                {'type': 'auth_1', 'data': {}, 'enabled': True},
                {'type': 'auth_2', 'data': {}, 'enabled': True},
            ),
        )


class TestGroupService(BaseServiceTestCase):
    def setUp(self):
        super().setUp()
        self.service = services.GroupService(self.dao)

    def test_remove_policy(self):
        def when(nb_deleted, group_exists=True, policy_exists=True):
            self.group_dao.remove_policy.return_value = nb_deleted
            self.group_dao.exists.return_value = group_exists
            self.policy_dao.exists.return_value = policy_exists

        when(nb_deleted=0, group_exists=False)
        assert_that(
            calling(self.service.remove_policy).with_args(s.group_uuid, s.policy_uuid),
            raises(exceptions.UnknownGroupException),
        )

        when(nb_deleted=0, policy_exists=False)
        assert_that(
            calling(self.service.remove_policy).with_args(s.group_uuid, s.policy_uuid),
            raises(exceptions.UnknownPolicyException),
        )

        when(nb_deleted=0)
        assert_that(
            calling(self.service.remove_policy).with_args(s.group_uuid, s.policy_uuid),
            not_(raises(Exception)),
        )

        when(nb_deleted=1)
        assert_that(
            calling(self.service.remove_policy).with_args(s.group_uuid, s.policy_uuid),
            not_(raises(Exception)),
        )

    def test_remove_user(self):
        def when(nb_deleted, group_exists=True, user_exists=True, system_managed=False):
            self.group_dao.remove_user.return_value = nb_deleted
            self.group_dao.exists.return_value = group_exists
            self.group_dao.is_system_managed.return_value = system_managed
            self.user_dao.exists.return_value = user_exists

        when(nb_deleted=0, group_exists=False)
        assert_that(
            calling(self.service.remove_user).with_args(s.group_uuid, s.user_uuid),
            raises(exceptions.UnknownGroupException),
        )

        when(nb_deleted=0, user_exists=False)
        assert_that(
            calling(self.service.remove_user).with_args(s.group_uuid, s.user_uuid),
            raises(exceptions.UnknownUserException),
        )

        when(nb_deleted=0, system_managed=True)
        assert_that(
            calling(self.service.remove_user).with_args(s.group_uuid, s.user_uuid),
            raises(exceptions.SystemGroupForbidden),
        )

        when(nb_deleted=0)
        assert_that(
            calling(self.service.remove_user).with_args(s.group_uuid, s.user_uuid),
            not_(raises(Exception)),
        )

        when(nb_deleted=1)
        assert_that(
            calling(self.service.remove_user).with_args(s.group_uuid, s.user_uuid),
            not_(raises(Exception)),
        )


class TestUserService(BaseServiceTestCase):
    def setUp(self):
        super().setUp()
        self.bus_publisher = Mock(BusPublisher)
        self.tenant_service = Mock(TenantService)
        self.service = services.UserService(
            self.dao, self.bus_publisher, self.tenant_service, encrypter=self.encrypter
        )

    def test_change_password(self):
        self.session_dao.delete_by_user.return_value = []
        self.user_dao.list_.return_value = []
        assert_that(
            calling(self.service.change_password).with_args(s.uuid, s.old, s.new),
            raises(exceptions.UnknownUserException),
        )

        self.user_dao.list_.return_value = [
            {'username': 'foobar', 'authentication_method': 'native'}
        ]
        with patch.object(self.service, 'verify_password', return_value=False):
            assert_that(
                calling(self.service.change_password).with_args(s.uuid, s.old, s.new),
                raises(exceptions.AuthenticationFailedException),
            )

        self.user_dao.list_.return_value = [
            {'username': 'foobar', 'authentication_method': 'native'}
        ]
        with patch.object(self.service, 'verify_password', return_value=True):
            self.service.change_password(s.uuid, s.old, s.new)
        self.user_dao.change_password.assert_called_once_with(s.uuid, s.salt, s.hash_)

    def test_change_password_external_auth(self):
        self.session_dao.delete_by_user.return_value = []
        self.user_dao.list_.return_value = [
            {'username': 'foobar', 'uuid': s.uuid, 'authentication_method': 'saml'}
        ]
        with patch.object(self.service, 'verify_password', return_value=True):
            assert_that(
                calling(self.service.change_password).with_args(s.uuid, s.old, s.new),
                raises(exceptions.PasswordIsManagedExternallyException),
            )

        self.user_dao.list_.return_value = [
            {
                'username': 'foobar',
                'uuid': s.uuid,
                'tenant_uuid': s.tenant_uuid,
                'authentication_method': 'default',
            }
        ]
        self.tenant_service.get_default_authentication_method.return_value = 'ldap'
        with patch.object(self.service, 'verify_password', return_value=True):
            assert_that(
                calling(self.service.change_password).with_args(
                    s.uuid, s.tenant_uuid, s.old, s.new
                ),
                raises(exceptions.PasswordIsManagedExternallyException),
            )

        self.user_dao.list_.return_value = [
            {
                'username': 'foobar',
                'uuid': s.uuid,
                'tenant_uuid': s.tenant_uuid,
                'authentication_method': 'default',
            }
        ]
        self.tenant_service.get_default_authentication_method.return_value = 'native'
        with patch.object(self.service, 'verify_password', return_value=True):
            self.service.change_password(s.uuid, s.tenant_uuid, s.old, s.new)
        self.user_dao.change_password.assert_called_once_with(s.uuid, s.salt, s.hash_)

    def test_delete_password(self):
        self.session_dao.delete_by_user.return_value = []
        self.user_dao.list_.return_value = []
        assert_that(
            calling(self.service.delete_password).with_args(
                username=s.username, email_address=None
            ),
            raises(exceptions.UnknownUserException),
        )
        self.user_dao.list_.assert_called_once_with(username=s.username, limit=1)

        self.user_dao.list_.reset_mock()
        assert_that(
            calling(self.service.delete_password).with_args(
                username=None, email_address=s.email_address
            ),
            raises(exceptions.UnknownUserException),
        )
        self.user_dao.list_.assert_called_once_with(
            email_address=s.email_address, limit=1
        )

        user_uuid = '4a2c93b6-4045-4116-8d53-263e3eac83dd'
        self.user_dao.list_.return_value = [{'uuid': user_uuid}]

        result = self.service.delete_password(email_address=s.email_address)

        self.user_dao.change_password.assert_called_once_with(
            user_uuid, salt=None, hash_=None
        )
        assert_that(result, has_entries(uuid=user_uuid))

    def test_remove_policy(self):
        def when(nb_deleted, user_exists=True, policy_exists=True):
            self.user_dao.remove_policy.return_value = nb_deleted
            self.user_dao.exists.return_value = user_exists
            self.policy_dao.exists.return_value = policy_exists

        when(nb_deleted=0, user_exists=False)
        assert_that(
            calling(self.service.remove_policy).with_args(s.user_uuid, s.policy_uuid),
            raises(exceptions.UnknownUserException),
        )

        when(nb_deleted=0, policy_exists=False)
        assert_that(
            calling(self.service.remove_policy).with_args(s.user_uuid, s.policy_uuid),
            raises(exceptions.UnknownPolicyException),
        )

        when(nb_deleted=0)
        assert_that(
            calling(self.service.remove_policy).with_args(s.user_uuid, s.policy_uuid),
            not_(raises(Exception)),
        )

        when(nb_deleted=1)
        assert_that(
            calling(self.service.remove_policy).with_args(s.user_uuid, s.policy_uuid),
            not_(raises(Exception)),
        )

    def test_that_new_user_calls_the_dao(self):
        params = {
            'username': 'foobar',
            'password': 's3cre7',
            'email_address': 'foobar@example.com',
            'tenant_uuid': s.tenant_uuid,
        }
        expected_db_params = {
            'username': 'foobar',
            'email_address': 'foobar@example.com',
            'salt': s.salt,
            'hash_': s.hash_,
            'tenant_uuid': s.tenant_uuid,
        }
        self.user_dao.create.return_value = {'uuid': s.user_uuid}
        self.user_dao.login_exists.return_value = False
        self.group_dao.get_all_users_group.return_value = Mock(uuid='')

        result = self.service.new_user(**params)

        self.user_dao.create.assert_called_once_with(**expected_db_params)
        assert_that(result, equal_to(self.user_dao.create.return_value))

        self.user_dao.create.reset_mock()

        params = {
            'username': 'foobar',
            'password': 's3cre7',
            'email_address': 'foobar@example.com',
        }
        expected_db_params = {
            'username': 'foobar',
            'email_address': 'foobar@example.com',
            'salt': s.salt,
            'hash_': s.hash_,
            'tenant_uuid': self.top_tenant_uuid,
        }
        self.user_dao.create.return_value = {'uuid': s.user_uuid}

        result = self.service.new_user(**params)

        self.user_dao.create.assert_called_once_with(**expected_db_params)
        assert_that(result, equal_to(self.user_dao.create.return_value))

    def test_assert_user_in_subtenant_visible(self):
        self.user_dao.get.return_value = Mock(tenant_uuid=s.user_tenant_uuid)
        self.tenant_dao.is_subtenant.return_value = True

        self.service.assert_user_in_subtenant(s.scoping_tenant_uuid, s.user_uuid)

        self.tenant_dao.is_subtenant.assert_called_once_with(
            s.user_tenant_uuid, str(s.scoping_tenant_uuid)
        )

    def test_assert_user_in_subtenant_outside_scope(self):
        self.user_dao.get.return_value = Mock(tenant_uuid=s.user_tenant_uuid)
        self.tenant_dao.is_subtenant.return_value = False

        assert_that(
            calling(self.service.assert_user_in_subtenant).with_args(
                s.scoping_tenant_uuid, s.user_uuid
            ),
            raises(exceptions.UnknownUserException),
        )

    def test_assert_user_in_subtenant_unknown_user(self):
        self.user_dao.get.return_value = None

        assert_that(
            calling(self.service.assert_user_in_subtenant).with_args(
                s.scoping_tenant_uuid, s.user_uuid
            ),
            raises(exceptions.UnknownUserException),
        )
        self.tenant_dao.is_subtenant.assert_not_called()


class TestTenantService(BaseServiceTestCase):
    def setUp(self):
        super().setUp()
        self.default_group_service = Mock()
        self.service = services.TenantService(
            self.dao,
            self.all_users_policies,
            self.default_group_service,
        )
        self.service._get = Mock()

    def test_get_by_uuid_or_slug(self):
        self.tenant_dao.find_uuid_by_uuid_or_slug.return_value = '2345-uuid'

        result = self.service.get_by_uuid_or_slug('slug2')

        self.tenant_dao.find_uuid_by_uuid_or_slug.assert_called_once_with('slug2')
        self.service._get.assert_called_with('2345-uuid')
        assert_that(result, equal_to(self.service._get.return_value))

    def test_get_by_uuid_or_slug_unknown(self):
        self.tenant_dao.find_uuid_by_uuid_or_slug.return_value = None

        assert_that(
            calling(self.service.get_by_uuid_or_slug).with_args('unknown'),
            raises(exceptions.UnknownTenantException),
        )

    def test_get_visible_tenant(self):
        self.tenant_dao.is_subtenant.return_value = True

        result = self.service.get(s.scoping_tenant_uuid, s.tenant_uuid)

        self.tenant_dao.is_subtenant.assert_called_once_with(
            str(s.tenant_uuid), str(s.scoping_tenant_uuid)
        )
        self.service._get.assert_called_once_with(s.tenant_uuid)
        assert_that(result, equal_to(self.service._get.return_value))

    def test_get_tenant_outside_scope(self):
        self.tenant_dao.is_subtenant.return_value = False

        assert_that(
            calling(self.service.get).with_args(s.scoping_tenant_uuid, s.tenant_uuid),
            raises(exceptions.UnknownTenantException),
        )
        self.service._get.assert_not_called()


class TestTokenServiceDeleteRefreshToken(BaseServiceTestCase):
    SCOPING_TENANT = 'scoping-tenant-uuid'
    USER_UUID = 'user-uuid'
    CLIENT_ID = 'my-client'
    REFRESH_TOKEN_UUID = 'refresh-token-uuid'
    TENANT_UUID = 'rt-tenant-uuid'

    def setUp(self):
        super().setUp()
        self.bus_publisher = Mock(BusPublisher)
        self.user_service = Mock()
        config = {
            'default_token_lifetime': 7200,
            'max_user_concurrent_sessions': 50,
            'backend_policies': {},
            'default_user_policy': None,
        }
        self.service = services.TokenService(
            config, self.dao, self.bus_publisher, self.user_service
        )
        self.tenant_dao.list_visible_tenants.return_value = [
            Mock(uuid=self.TENANT_UUID),
        ]
        self.refresh_token = {
            'uuid': self.REFRESH_TOKEN_UUID,
            'client_id': self.CLIENT_ID,
            'user_uuid': self.USER_UUID,
            'tenant_uuid': self.TENANT_UUID,
            'mobile': True,
        }
        self.refresh_token_dao.get_by_user.return_value = self.refresh_token
        self.refresh_token_dao.get_by_uuid.return_value = self.refresh_token

    def _expected_refresh_token_deleted_event(self):
        return RefreshTokenDeletedEvent(
            self.CLIENT_ID, True, self.TENANT_UUID, self.USER_UUID
        )

    def test_delete_refresh_token(self):
        self.service.delete_refresh_token(
            self.SCOPING_TENANT, self.USER_UUID, self.CLIENT_ID
        )

        self.session_dao.delete_by_refresh_token_uuid.assert_not_called()
        self.token_dao.delete.assert_not_called()
        self.refresh_token_dao.delete.assert_called_once_with(
            [self.TENANT_UUID], self.USER_UUID, self.CLIENT_ID
        )
        self.bus_publisher.publish.assert_called_once_with(
            self._expected_refresh_token_deleted_event()
        )

    def test_delete_refresh_token_by_uuid(self):
        self.service.delete_refresh_token_by_uuid(self.REFRESH_TOKEN_UUID)

        self.session_dao.delete_by_refresh_token_uuid.assert_not_called()
        self.token_dao.delete.assert_not_called()
        self.refresh_token_dao.delete.assert_called_once_with(
            [self.TENANT_UUID], self.USER_UUID, self.CLIENT_ID
        )
        self.bus_publisher.publish.assert_called_once_with(
            self._expected_refresh_token_deleted_event()
        )


class TestTokenServicePurgeRefreshTokenAndSessions(BaseServiceTestCase):
    USER_UUID = 'user-uuid'
    CLIENT_ID = 'my-client'
    REFRESH_TOKEN_UUID = 'refresh-token-uuid'
    TENANT_UUID = 'rt-tenant-uuid'

    def setUp(self):
        super().setUp()
        self.bus_publisher = Mock(BusPublisher)
        self.user_service = Mock()
        config = {
            'default_token_lifetime': 7200,
            'max_user_concurrent_sessions': 50,
            'backend_policies': {},
            'default_user_policy': None,
        }
        self.service = services.TokenService(
            config, self.dao, self.bus_publisher, self.user_service
        )
        self.refresh_token = {
            'uuid': self.REFRESH_TOKEN_UUID,
            'client_id': self.CLIENT_ID,
            'user_uuid': self.USER_UUID,
            'tenant_uuid': self.TENANT_UUID,
            'mobile': True,
        }
        self.refresh_token_dao.get_by_uuid.return_value = self.refresh_token
        self.refresh_token_dao.get_existing_refresh_token.return_value = (
            self.REFRESH_TOKEN_UUID
        )

    def _expected_refresh_token_deleted_event(self):
        return RefreshTokenDeletedEvent(
            self.CLIENT_ID, True, self.TENANT_UUID, self.USER_UUID
        )

    def test_purge_refresh_token_and_sessions_bulk_deletes_sessions(self):
        self.session_dao.delete_by_refresh_token_uuid.return_value = [
            'session-1',
            'session-2',
        ]

        revoked_count = self.service.purge_refresh_token_and_sessions(
            self.REFRESH_TOKEN_UUID
        )

        assert_that(revoked_count, equal_to(2))
        self.refresh_token_dao.get_by_uuid.assert_called_once_with(
            self.REFRESH_TOKEN_UUID
        )
        self.session_dao.delete_by_refresh_token_uuid.assert_called_once_with(
            self.REFRESH_TOKEN_UUID
        )
        # legacy per-token delete must NOT be used
        self.token_dao.delete.assert_not_called()
        self.refresh_token_dao.delete.assert_called_once_with(
            [self.TENANT_UUID], self.USER_UUID, self.CLIENT_ID
        )
        # 2 SessionDeletedEvent + 1 RefreshTokenDeletedEvent
        assert_that(
            self.bus_publisher.publish.call_args_list,
            contains_exactly(
                (
                    (
                        SessionDeletedEvent(
                            'session-1', self.TENANT_UUID, self.USER_UUID
                        ),
                    ),
                ),
                (
                    (
                        SessionDeletedEvent(
                            'session-2', self.TENANT_UUID, self.USER_UUID
                        ),
                    ),
                ),
                ((self._expected_refresh_token_deleted_event(),),),
            ),
        )

    def test_purge_refresh_token_and_sessions_with_no_active_sessions(self):
        self.session_dao.delete_by_refresh_token_uuid.return_value = []

        revoked_count = self.service.purge_refresh_token_and_sessions(
            self.REFRESH_TOKEN_UUID
        )

        assert_that(revoked_count, equal_to(0))
        self.session_dao.delete_by_refresh_token_uuid.assert_called_once_with(
            self.REFRESH_TOKEN_UUID
        )
        self.refresh_token_dao.delete.assert_called_once_with(
            [self.TENANT_UUID], self.USER_UUID, self.CLIENT_ID
        )
        self.bus_publisher.publish.assert_called_once_with(
            self._expected_refresh_token_deleted_event()
        )

    def test_purge_refresh_token_and_sessions_by_client_id(self):
        self.session_dao.delete_by_refresh_token_uuid.return_value = ['session-1']

        revoked_count = self.service.purge_refresh_token_and_sessions_by_client_id(
            self.USER_UUID, self.CLIENT_ID
        )

        assert_that(revoked_count, equal_to(1))
        self.refresh_token_dao.get_existing_refresh_token.assert_called_once_with(
            self.CLIENT_ID, self.USER_UUID
        )
        self.refresh_token_dao.get_by_uuid.assert_called_once_with(
            self.REFRESH_TOKEN_UUID
        )
        self.session_dao.delete_by_refresh_token_uuid.assert_called_once_with(
            self.REFRESH_TOKEN_UUID
        )
        self.token_dao.delete.assert_not_called()
        self.refresh_token_dao.delete.assert_called_once_with(
            [self.TENANT_UUID], self.USER_UUID, self.CLIENT_ID
        )
        assert_that(
            self.bus_publisher.publish.call_args_list,
            contains_exactly(
                (
                    (
                        SessionDeletedEvent(
                            'session-1', self.TENANT_UUID, self.USER_UUID
                        ),
                    ),
                ),
                ((self._expected_refresh_token_deleted_event(),),),
            ),
        )

    def test_purge_refresh_token_and_sessions_by_client_id_when_unknown(self):
        self.refresh_token_dao.get_existing_refresh_token.return_value = None

        assert_that(
            calling(
                self.service.purge_refresh_token_and_sessions_by_client_id
            ).with_args(self.USER_UUID, self.CLIENT_ID),
            raises(exceptions.UnknownRefreshToken),
        )
        self.session_dao.delete_by_refresh_token_uuid.assert_not_called()
        self.refresh_token_dao.delete.assert_not_called()
        self.bus_publisher.publish.assert_not_called()
