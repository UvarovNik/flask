import atexit
import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, create_engine, func
from sqlalchemy.orm import DeclarativeBase, MappedColumn, mapped_column, relationship, sessionmaker


class Base(DeclarativeBase):
    pass


engine = None
Session = sessionmaker()


def init_db(app):
    global engine
    uri = app.config.get('SQLALCHEMY_DATABASE_URI', 'sqlite:///app.db')
    engine = create_engine(uri)
    Session.configure(bind=engine)
    atexit.register(engine.dispose)
    Base.metadata.create_all(bind=engine)


class User(Base):
    __tablename__ = 'user'

    id: MappedColumn[int] = mapped_column(Integer, primary_key=True)
    email: MappedColumn[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    password_hash: MappedColumn[str] = mapped_column(String(256), nullable=False)
    created_at: MappedColumn[datetime.datetime] = mapped_column(
        DateTime, server_default=func.now()
    )

    announcements = relationship('Announcement', backref='owner', lazy='dynamic')

    @property
    def id_dict(self):
        return {'id': self.id}

    @property
    def dict(self):
        return {
            'id': self.id,
            'email': self.email,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class Announcement(Base):
    __tablename__ = 'announcement'

    id: MappedColumn[int] = mapped_column(Integer, primary_key=True)
    title: MappedColumn[str] = mapped_column(String(200), nullable=False)
    description: MappedColumn[str] = mapped_column(Text, nullable=False)
    created_date: MappedColumn[datetime.datetime] = mapped_column(
        DateTime, server_default=func.now()
    )
    owner_id: MappedColumn[int] = mapped_column(Integer, ForeignKey('user.id'), nullable=False)

    @property
    def dict(self):
        return {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'created_date': self.created_date.isoformat() if self.created_date else None,
            'owner': self.owner.dict if self.owner else None,
        }
