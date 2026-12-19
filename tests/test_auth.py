from app.server import app, create_token
from tests.conftest import auth_headers, login_user, register_user


def test_register_success(client):
    response = client.post('/users', json={
        'email': 'new@example.com',
        'password': 'securepass',
    })
    assert response.status_code == 201
    data = response.get_json()
    assert data['email'] == 'new@example.com'
    assert isinstance(data['id'], int)
    assert 'password_hash' not in data


def test_register_duplicate_email(client):
    register_user(client, 'dup@example.com', 'pass123')
    response = client.post('/users', json={
        'email': 'dup@example.com',
        'password': 'pass456',
    })
    assert response.status_code == 400
    assert 'error' in response.get_json()


def test_register_missing_fields(client):
    response = client.post('/users', json={'email': 'test@example.com'})
    assert response.status_code == 400


def test_register_invalid_json_body(client):
    response = client.post('/users', data='not json', content_type='text/plain')
    assert response.status_code == 400
    assert 'error' in response.get_json()


def test_login_success(client):
    register_user(client, 'login@example.com', 'correctpass')
    response = client.post('/login', json={
        'email': 'login@example.com',
        'password': 'correctpass',
    })
    assert response.status_code == 200
    assert 'token' in response.get_json()


def test_login_wrong_password(client):
    register_user(client, 'wrong@example.com', 'correctpass')
    response = client.post('/login', json={
        'email': 'wrong@example.com',
        'password': 'wrongpass',
    })
    assert response.status_code == 401


def test_login_user_not_found(client):
    response = client.post('/login', json={
        'email': 'nobody@example.com',
        'password': 'pass',
    })
    assert response.status_code == 401


def test_login_missing_fields(client):
    response = client.post('/login', json={'email': 'login@example.com'})
    assert response.status_code == 400


def test_get_user_success(client):
    user_id = register_user(client, 'getuser@example.com', 'correctpass')
    response = client.get(f'/users/{user_id}')
    assert response.status_code == 200
    data = response.get_json()
    assert data['email'] == 'getuser@example.com'
    assert 'password_hash' not in data


def test_get_user_not_found(client):
    response = client.get('/users/9999')
    assert response.status_code == 404


def test_patch_user_as_owner(client):
    user_id = register_user(client, 'patchuser@example.com', 'oldpass')
    token = login_user(client, 'patchuser@example.com', 'oldpass')
    response = client.patch(
        f'/users/{user_id}',
        json={'email': 'new@example.com'},
        headers=auth_headers(token),
    )
    assert response.status_code == 200
    assert response.get_json()['email'] == 'new@example.com'


def test_patch_user_without_auth(client):
    user_id = register_user(client, 'patchnoauth@example.com', 'pass123')
    response = client.patch(f'/users/{user_id}', json={'email': 'x@example.com'})
    assert response.status_code == 401


def test_patch_user_as_other_user(client):
    owner_id = register_user(client, 'owner@example.com', 'pass123')
    register_user(client, 'other@example.com', 'pass456')
    other_token = login_user(client, 'other@example.com', 'pass456')
    response = client.patch(
        f'/users/{owner_id}',
        json={'email': 'hacked@example.com'},
        headers=auth_headers(other_token),
    )
    assert response.status_code == 403


def test_patch_user_empty_email(client):
    user_id = register_user(client, 'patchempty@example.com', 'pass123')
    token = login_user(client, 'patchempty@example.com', 'pass123')
    response = client.patch(
        f'/users/{user_id}',
        json={'email': '   '},
        headers=auth_headers(token),
    )
    assert response.status_code == 400


def test_delete_user_as_owner(client):
    user_id = register_user(client, 'deleteuser@example.com', 'pass123')
    token = login_user(client, 'deleteuser@example.com', 'pass123')
    response = client.delete(f'/users/{user_id}', headers=auth_headers(token))
    assert response.status_code == 200
    assert client.get(f'/users/{user_id}').status_code == 404


def test_delete_user_as_other_user(client):
    owner_id = register_user(client, 'delowner@example.com', 'pass123')
    register_user(client, 'delother@example.com', 'pass456')
    other_token = login_user(client, 'delother@example.com', 'pass456')
    response = client.delete(f'/users/{owner_id}', headers=auth_headers(other_token))
    assert response.status_code == 403


def test_expired_token(client):
    user_id = register_user(client, 'expired@example.com', 'pass123')
    token = create_token(user_id)
    app.config['TOKEN_MAX_AGE'] = -1
    response = client.delete(f'/users/{user_id}', headers=auth_headers(token))
    assert response.status_code == 401
    assert 'expired' in response.get_json()['error'].lower()


def test_init_db_binds_session(tmp_path):
    from flask import Flask
    import app.db as db

    original_engine = db.engine
    original_bind = db.Session.kw.get('bind')
    test_app = Flask('test_init_db')
    test_app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{tmp_path / "test.db"}'
    try:
        db.init_db(test_app)
        session = db.Session()
        user = db.User(email='bound@example.com', password_hash='hash')
        session.add(user)
        session.commit()
        assert user.id is not None
        session.close()
    finally:
        if db.engine is not None and db.engine is not original_engine:
            db.engine.dispose()
        db.engine = original_engine
        db.Session.configure(bind=original_bind)
