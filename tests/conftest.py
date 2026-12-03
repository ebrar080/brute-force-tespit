import pytest

from app import create_app, db
from app.models import Organization, User


@pytest.fixture
def app():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-secret-key",
    })
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def organization(app):
    with app.app_context():
        item = Organization(name="Test Şirketi")
        db.session.add(item)
        db.session.commit()
        return item.id


@pytest.fixture
def user(app, organization):
    with app.app_context():
        item = User(organization_id=organization, full_name="Normal Yönetici", username="normaluser", email="normal@example.com", role="organization_admin")
        item.set_password("StrongPass123")
        db.session.add(item)
        db.session.commit()
        return item.id


@pytest.fixture
def admin(app):
    with app.app_context():
        item = User(username="admin", role="admin")
        item.set_password("AdminPass123")
        db.session.add(item)
        db.session.commit()
        return item.id
