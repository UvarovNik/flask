import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.db as db
from app.db import Base
from app.server import app


@pytest.fixture
def client():
    test_engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(bind=test_engine)

    original_session = db.Session
    db.Session = sessionmaker(bind=test_engine)

    app.config['TESTING'] = True
    app.config['SECRET_KEY'] = 'test-secret-key'
    app.config['TOKEN_MAX_AGE'] = 3600

    with app.test_client() as client:
        yield client

    db.Session = original_session
    Base.metadata.drop_all(bind=test_engine)


def register_user(client, email, password):
    response = client.post('/users', json={'email': email, 'password': password})
    assert response.status_code == 201
    return response.get_json()['id']


def login_user(client, email, password):
    response = client.post('/login', json={'email': email, 'password': password})
    assert response.status_code == 200
    return response.get_json()['token']


def auth_headers(token):
    return {'Authorization': f'Bearer {token}'}


def create_announcement(client, title, description, token):
    return client.post(
        '/announcements',
        json={'title': title, 'description': description},
        headers=auth_headers(token),
    )


def get_announcement(client, announcement_id):
    return client.get(f'/announcements/{announcement_id}')


def delete_announcement(client, announcement_id, token=None):
    headers = auth_headers(token) if token else {}
    return client.delete(f'/announcements/{announcement_id}', headers=headers)
