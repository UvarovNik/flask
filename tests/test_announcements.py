from tests.conftest import (
    auth_headers,
    create_announcement,
    delete_announcement,
    get_announcement,
    login_user,
    register_user,
)


def test_create_announcement_success(client):
    register_user(client, 'creator@example.com', 'pass123')
    token = login_user(client, 'creator@example.com', 'pass123')
    response = create_announcement(client, 'Test ad', 'Test description', token)
    assert response.status_code == 201
    data = response.get_json()
    assert data['title'] == 'Test ad'
    assert data['description'] == 'Test description'
    assert data['owner']['email'] == 'creator@example.com'


def test_create_announcement_without_auth(client):
    register_user(client, 'nobody@example.com', 'pass123')
    response = client.post('/announcements', json={
        'title': 'Test ad',
        'description': 'Test description',
    })
    assert response.status_code == 401


def test_create_announcement_rejects_x_user_id_header(client):
    user_id = register_user(client, 'spoof@example.com', 'pass123')
    response = client.post(
        '/announcements',
        json={'title': 'Spoofed', 'description': 'Should fail'},
        headers={'X-User-Id': str(user_id)},
    )
    assert response.status_code == 401


def test_create_announcement_invalid_token(client):
    response = client.post(
        '/announcements',
        json={'title': 'Bad token', 'description': 'Should fail'},
        headers=auth_headers('not-a-valid-token'),
    )
    assert response.status_code == 401


def test_create_announcement_missing_fields(client):
    register_user(client, 'missing@example.com', 'pass123')
    token = login_user(client, 'missing@example.com', 'pass123')
    response = create_announcement(client, 'Only title', '', token)
    assert response.status_code == 400


def test_get_announcement_success(client):
    register_user(client, 'getuser@example.com', 'pass123')
    token = login_user(client, 'getuser@example.com', 'pass123')
    created = create_announcement(client, 'Get me', 'Find me', token).get_json()
    response = get_announcement(client, created['id'])
    assert response.status_code == 200
    assert response.get_json()['title'] == 'Get me'


def test_get_announcement_not_found(client):
    response = get_announcement(client, 9999)
    assert response.status_code == 404


def test_delete_announcement_as_owner(client):
    register_user(client, 'owner@example.com', 'pass123')
    token = login_user(client, 'owner@example.com', 'pass123')
    created = create_announcement(client, 'Delete me', 'Please delete', token).get_json()
    response = delete_announcement(client, created['id'], token)
    assert response.status_code == 200
    assert get_announcement(client, created['id']).status_code == 404


def test_delete_announcement_as_non_owner(client):
    register_user(client, 'owner2@example.com', 'pass123')
    owner_token = login_user(client, 'owner2@example.com', 'pass123')
    register_user(client, 'other@example.com', 'pass456')
    other_token = login_user(client, 'other@example.com', 'pass456')
    created = create_announcement(client, 'Not yours', 'Cannot delete', owner_token).get_json()
    response = delete_announcement(client, created['id'], other_token)
    assert response.status_code == 403
    assert 'owner' in response.get_json()['error'].lower()


def test_delete_announcement_not_found(client):
    register_user(client, 'nobody2@example.com', 'pass123')
    token = login_user(client, 'nobody2@example.com', 'pass123')
    response = delete_announcement(client, 9999, token)
    assert response.status_code == 404


def test_patch_announcement_as_owner(client):
    register_user(client, 'patchowner@example.com', 'pass123')
    token = login_user(client, 'patchowner@example.com', 'pass123')
    created = create_announcement(client, 'Old title', 'Old description', token).get_json()

    response = client.patch(
        f"/announcements/{created['id']}",
        json={'title': 'New title'},
        headers=auth_headers(token),
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data['title'] == 'New title'
    assert data['description'] == 'Old description'


def test_patch_announcement_as_non_owner(client):
    register_user(client, 'patchowner2@example.com', 'pass123')
    owner_token = login_user(client, 'patchowner2@example.com', 'pass123')
    register_user(client, 'patchother@example.com', 'pass456')
    other_token = login_user(client, 'patchother@example.com', 'pass456')
    created = create_announcement(client, 'Owner title', 'Owner description', owner_token).get_json()

    response = client.patch(
        f"/announcements/{created['id']}",
        json={'title': 'Hacked'},
        headers=auth_headers(other_token),
    )
    assert response.status_code == 403
    assert 'owner' in response.get_json()['error'].lower()


def test_patch_announcement_without_auth(client):
    register_user(client, 'patchowner3@example.com', 'pass123')
    token = login_user(client, 'patchowner3@example.com', 'pass123')
    created = create_announcement(client, 'Title', 'Description', token).get_json()

    response = client.patch(
        f"/announcements/{created['id']}",
        json={'title': 'No auth'},
    )
    assert response.status_code == 401


def test_patch_announcement_not_found(client):
    register_user(client, 'patchnobody@example.com', 'pass123')
    token = login_user(client, 'patchnobody@example.com', 'pass123')
    response = client.patch(
        '/announcements/9999',
        json={'title': 'Missing'},
        headers=auth_headers(token),
    )
    assert response.status_code == 404


def test_patch_announcement_empty_title(client):
    register_user(client, 'patchempty@example.com', 'pass123')
    token = login_user(client, 'patchempty@example.com', 'pass123')
    created = create_announcement(client, 'Valid', 'Description', token).get_json()

    response = client.patch(
        f"/announcements/{created['id']}",
        json={'title': '   '},
        headers=auth_headers(token),
    )
    assert response.status_code == 400


def test_cyrillic_json_response_not_escaped(client):
    register_user(client, 'cyrillic@example.com', 'pass123')
    token = login_user(client, 'cyrillic@example.com', 'pass123')
    response = create_announcement(client, 'Продам велосипед', 'Почти новый', token)
    assert response.status_code == 201
    raw_body = response.get_data(as_text=True)
    assert 'Продам велосипед' in raw_body
    assert 'Почти новый' in raw_body
    assert '\\u04' not in raw_body
