if __package__ in (None, ''):
    import os
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import os

from flask import Flask, jsonify, request
from flask.views import MethodView
from flask_bcrypt import Bcrypt
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.exc import IntegrityError

import app.db as db
from app.errors import HttpError
from app.schema import (
    CreateAnnouncement,
    CreateUser,
    LoginUser,
    UpdateAnnouncement,
    UpdateUser,
    validate,
)

app = Flask('app')
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-key')
app.config['TOKEN_MAX_AGE'] = int(os.getenv('TOKEN_MAX_AGE', '3600'))
app.json.ensure_ascii = False
bcrypt = Bcrypt(app)


def hash_password(password: str) -> str:
    password = password.encode()
    password = bcrypt.generate_password_hash(password)
    password = password.decode()
    return password


def check_password(password: str, password_hash: str) -> bool:
    return bcrypt.check_password_hash(password_hash, password)


def get_token_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(app.config['SECRET_KEY'], salt='auth-token')


def create_token(user_id: int) -> str:
    return get_token_serializer().dumps({'user_id': user_id})


def verify_token(token: str) -> int:
    try:
        data = get_token_serializer().loads(token, max_age=app.config['TOKEN_MAX_AGE'])
    except SignatureExpired:
        raise HttpError('token expired', 401)
    except BadSignature:
        raise HttpError('invalid token', 401)
    user_id = data.get('user_id') if isinstance(data, dict) else None
    if not isinstance(user_id, int):
        raise HttpError('invalid token', 401)
    return user_id


@app.before_request
def before_request():
    request.session = db.Session()


@app.teardown_request
def teardown_request(exception=None):
    session = getattr(request, 'session', None)
    if session is not None:
        session.close()


@app.errorhandler(HttpError)
def error_handler(err: HttpError):
    response = jsonify({'error': err.message})
    response.status_code = err.status_code
    return response


def get_user(user_id: int):
    user = request.session.get(db.User, user_id)
    if user is None:
        raise HttpError('user not found', 404)
    return user


def get_user_by_email(email: str):
    return request.session.query(db.User).filter_by(email=email).first()


def get_current_user_id() -> int:
    auth_header = request.headers.get('Authorization', '')
    scheme, _, token = auth_header.partition(' ')
    if scheme.lower() != 'bearer' or not token.strip():
        raise HttpError('authorization required', 401)
    user_id = verify_token(token.strip())
    get_user(user_id)
    return user_id


def get_announcement(announcement_id: int):
    announcement = request.session.get(db.Announcement, announcement_id)
    if announcement is None:
        raise HttpError('announcement not found', 404)
    return announcement


def add_user(user: db.User):
    request.session.add(user)
    try:
        request.session.commit()
    except IntegrityError:
        request.session.rollback()
        raise HttpError('user already exists', 400)


def add_announcement(announcement: db.Announcement):
    request.session.add(announcement)
    try:
        request.session.commit()
    except IntegrityError:
        request.session.rollback()
        raise HttpError('failed to create announcement', 400)


# ---- Auth ----

class LoginView(MethodView):
    def post(self):
        json_data = validate(request.get_json(silent=True), LoginUser)
        user = get_user_by_email(json_data['email'])
        if user is None or not check_password(json_data['password'], user.password_hash):
            raise HttpError('invalid email or password', 401)
        token = create_token(user.id)
        return jsonify({'token': token}), 200


class UserView(MethodView):
    def get(self, user_id):
        user = get_user(user_id)
        return jsonify(user.dict)

    def post(self):
        json_data = validate(request.get_json(silent=True), CreateUser)
        user = db.User(email=json_data['email'], password_hash=hash_password(json_data['password']))
        add_user(user)
        return jsonify(user.dict), 201

    def patch(self, user_id):
        current_user_id = get_current_user_id()
        if current_user_id != user_id:
            raise HttpError('only the owner can edit this user', 403)
        json_data = validate(request.get_json(silent=True), UpdateUser)
        user = get_user(user_id)
        if json_data.get('email') is not None:
            user.email = json_data['email']
        if json_data.get('password') is not None:
            user.password_hash = hash_password(json_data['password'])
        add_user(user)
        return jsonify(user.dict)

    def delete(self, user_id):
        current_user_id = get_current_user_id()
        if current_user_id != user_id:
            raise HttpError('only the owner can delete this user', 403)
        user = get_user(user_id)
        request.session.delete(user)
        request.session.commit()
        return jsonify({'message': 'deleted'})


login_view = LoginView.as_view('login')
user_view = UserView.as_view('user')

# ---- Announcements ----

class AnnouncementView(MethodView):
    def post(self):
        user_id = get_current_user_id()
        json_data = validate(request.get_json(silent=True), CreateAnnouncement)

        announcement = db.Announcement(
            title=json_data['title'],
            description=json_data['description'],
            owner_id=user_id,
        )
        add_announcement(announcement)
        return jsonify(announcement.dict), 201

    def get(self, announcement_id):
        announcement = get_announcement(announcement_id)
        return jsonify(announcement.dict)

    def patch(self, announcement_id):
        user_id = get_current_user_id()
        announcement = get_announcement(announcement_id)
        if announcement.owner_id != user_id:
            raise HttpError('only the owner can edit this announcement', 403)

        json_data = validate(request.get_json(silent=True), UpdateAnnouncement)
        if json_data.get('title') is not None:
            announcement.title = json_data['title']
        if json_data.get('description') is not None:
            announcement.description = json_data['description']
        add_announcement(announcement)
        return jsonify(announcement.dict)

    def delete(self, announcement_id):
        user_id = get_current_user_id()

        announcement = get_announcement(announcement_id)
        if announcement.owner_id != user_id:
            raise HttpError('only the owner can delete this announcement', 403)
        request.session.delete(announcement)
        request.session.commit()
        return jsonify({'message': 'deleted'})


announcement_view = AnnouncementView.as_view('announcement')

# ---- Routes ----

db.init_db(app)

app.add_url_rule('/login', view_func=login_view, methods=['POST'])
app.add_url_rule('/users', view_func=user_view, methods=['POST'])
app.add_url_rule('/users/<int:user_id>', view_func=user_view, methods=['GET', 'PATCH', 'DELETE'])
app.add_url_rule('/announcements', view_func=announcement_view, methods=['POST'])
app.add_url_rule('/announcements/<int:announcement_id>', view_func=announcement_view, methods=['GET', 'PATCH', 'DELETE'])


if __name__ == '__main__':
    app.run()
