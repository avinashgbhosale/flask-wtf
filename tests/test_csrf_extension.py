import pytest
from flask import Blueprint
from flask import g
from flask import render_template_string
from flask import request

from flask_wtf import FlaskForm
from flask_wtf.csrf import csrf_meta_tag
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect
from flask_wtf.csrf import generate_csrf


@pytest.fixture
def app(app):
    CSRFProtect(app)

    @app.route("/", methods=["GET", "POST"])
    def index():
        pass

    @app.after_request
    def add_csrf_header(response):
        response.headers.set("X-CSRF-Token", generate_csrf())
        return response

    return app


@pytest.fixture
def csrf(app):
    return app.extensions["csrf"]


def test_render_token(req_ctx):
    token = generate_csrf()
    assert render_template_string("{{ csrf_token() }}") == token


def test_csrf_meta_tag_default(req_ctx):
    token = generate_csrf()
    rendered = csrf_meta_tag()
    assert rendered == f'<meta name="csrf-token" content="{token}">'


def test_csrf_meta_tag_custom_name_param(req_ctx):
    token = generate_csrf()
    rendered = csrf_meta_tag(name="x-csrf")
    assert rendered == f'<meta name="x-csrf" content="{token}">'


def test_csrf_meta_tag_config(app, req_ctx):
    app.config["WTF_CSRF_META_NAME"] = "authenticity-token"
    token = generate_csrf()
    rendered = csrf_meta_tag()
    assert rendered == f'<meta name="authenticity-token" content="{token}">'


def test_csrf_meta_tag_param_overrides_config(app, req_ctx):
    app.config["WTF_CSRF_META_NAME"] = "from-config"
    token = generate_csrf()
    rendered = csrf_meta_tag(name="from-param")
    assert rendered == f'<meta name="from-param" content="{token}">'


def test_csrf_meta_tag_jinja(req_ctx):
    token = generate_csrf()
    assert (
        render_template_string("{{ csrf_meta_tag() }}")
        == f'<meta name="csrf-token" content="{token}">'
    )


def test_csrf_meta_tag_escapes_name(req_ctx):
    token = generate_csrf()
    rendered = csrf_meta_tag(name='"><script>alert(1)</script>')
    assert "<script>" not in rendered
    assert f'content="{token}"' in rendered


def test_protect(app, client, app_ctx):
    response = client.post("/")
    assert response.status_code == 400
    assert "The CSRF token is missing." in response.get_data(as_text=True)

    app.config["WTF_CSRF_ENABLED"] = False
    assert client.post("/").get_data() == b""
    app.config["WTF_CSRF_ENABLED"] = True

    app.config["WTF_CSRF_CHECK_DEFAULT"] = False
    assert client.post("/").get_data() == b""
    app.config["WTF_CSRF_CHECK_DEFAULT"] = True

    assert client.options("/").status_code == 200
    assert client.post("/not-found").status_code == 404

    response = client.get("/")
    assert response.status_code == 200
    token = response.headers["X-CSRF-Token"]
    assert client.post("/", data={"csrf_token": token}).status_code == 200
    assert client.post("/", data={"prefix-csrf_token": token}).status_code == 200
    assert client.post("/", data={"prefix-csrf_token": ""}).status_code == 400
    assert client.post("/", headers={"X-CSRF-Token": token}).status_code == 200


def test_same_origin(client):
    token = client.get("/").headers["X-CSRF-Token"]
    response = client.post(
        "/", base_url="https://localhost", headers={"X-CSRF-Token": token}
    )
    data = response.get_data(as_text=True)
    assert "The referrer header is missing." in data

    response = client.post(
        "/",
        base_url="https://localhost",
        headers={"X-CSRF-Token": token, "Referer": "http://localhost/"},
    )
    data = response.get_data(as_text=True)
    assert "The referrer does not match the host." in data

    response = client.post(
        "/",
        base_url="https://localhost",
        headers={"X-CSRF-Token": token, "Referer": "https://other/"},
    )
    data = response.get_data(as_text=True)
    assert "The referrer does not match the host." in data

    response = client.post(
        "/",
        base_url="https://localhost",
        headers={"X-CSRF-Token": token, "Referer": "https://localhost:8080/"},
    )
    data = response.get_data(as_text=True)
    assert "The referrer does not match the host." in data

    response = client.post(
        "/",
        base_url="https://localhost",
        headers={"X-CSRF-Token": token, "Referer": "https://localhost/"},
    )
    assert response.status_code == 200


def test_form_csrf_short_circuit(app, client):
    @app.route("/skip", methods=["POST"])
    def skip():
        assert g.get("csrf_valid")
        # don't pass the token, then validate the form
        # this would fail if CSRFProtect didn't run
        form = FlaskForm(None)
        assert form.validate()

    token = client.get("/").headers["X-CSRF-Token"]
    response = client.post("/skip", headers={"X-CSRF-Token": token})
    assert response.status_code == 200


def test_exempt_view(app, csrf, client):
    @app.route("/exempt", methods=["POST"])
    @csrf.exempt
    def exempt():
        pass

    response = client.post("/exempt")
    assert response.status_code == 200

    csrf.exempt("test_csrf_extension.index")
    response = client.post("/")
    assert response.status_code == 200


def test_manual_protect(app, csrf, client):
    @app.route("/manual", methods=["GET", "POST"])
    @csrf.exempt
    def manual():
        csrf.protect()

    response = client.get("/manual")
    assert response.status_code == 200

    response = client.post("/manual")
    assert response.status_code == 400


def test_protect_apply_exemptions(app, csrf, client):
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False

    @app.before_request
    def custom():
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return
        csrf.protect(apply_exemptions=True)

    @app.route("/api", methods=["POST"])
    def api():
        pass

    @app.route("/webhook", methods=["POST"])
    @csrf.exempt
    def webhook():
        pass

    bp = Blueprint("public", __name__, url_prefix="/public")
    csrf.exempt(bp)

    @bp.route("/", methods=["POST"])
    def public():
        pass

    app.register_blueprint(bp)

    assert client.post("/api").status_code == 400
    assert client.post("/api", headers={"Authorization": "Bearer x"}).status_code == 200
    assert client.post("/webhook").status_code == 200
    assert client.post("/public/").status_code == 200
    assert client.post("/missing").status_code == 404


def test_exempt_blueprint(app, csrf, client):
    bp = Blueprint("exempt", __name__, url_prefix="/exempt")
    csrf.exempt(bp)

    @bp.route("/", methods=["POST"])
    def index():
        pass

    app.register_blueprint(bp)
    response = client.post("/exempt/")
    assert response.status_code == 200


def test_exempt_nested_blueprint(app, csrf, client):
    bp1 = Blueprint("exempt1", __name__, url_prefix="/")
    bp2 = Blueprint("exempt2", __name__, url_prefix="/exempt")
    csrf.exempt(bp2)

    @bp2.route("/", methods=["POST"])
    def index():
        pass

    bp1.register_blueprint(bp2)
    app.register_blueprint(bp1)

    response = client.post("/exempt/")
    assert response.status_code == 200


def test_exempt_parent_blueprint_exempts_nested(app, csrf, client):
    parent = Blueprint("parent", __name__, url_prefix="/parent")
    child = Blueprint("child", __name__, url_prefix="/child")
    grandchild = Blueprint("grandchild", __name__, url_prefix="/grandchild")

    @parent.route("/", methods=["POST"])
    def parent_view():
        pass

    @child.route("/", methods=["POST"])
    def child_view():
        pass

    @grandchild.route("/", methods=["POST"])
    def grandchild_view():
        pass

    child.register_blueprint(grandchild)
    parent.register_blueprint(child)
    csrf.exempt(parent)
    app.register_blueprint(parent)

    assert client.post("/parent/").status_code == 200
    assert client.post("/parent/child/").status_code == 200
    assert client.post("/parent/child/grandchild/").status_code == 200
    assert client.post("/").status_code == 400


def test_exempt_intermediate_blueprint_does_not_exempt_parent(app, csrf, client):
    parent = Blueprint("parent", __name__, url_prefix="/parent")
    child = Blueprint("child", __name__, url_prefix="/child")
    grandchild = Blueprint("grandchild", __name__, url_prefix="/grandchild")

    @parent.route("/", methods=["POST"])
    def parent_view():
        pass

    @child.route("/", methods=["POST"])
    def child_view():
        pass

    @grandchild.route("/", methods=["POST"])
    def grandchild_view():
        pass

    child.register_blueprint(grandchild)
    parent.register_blueprint(child)
    csrf.exempt(child)
    app.register_blueprint(parent)

    assert client.post("/parent/").status_code == 400
    assert client.post("/parent/child/").status_code == 200
    assert client.post("/parent/child/grandchild/").status_code == 200


def test_exempt_parent_blueprint_shared_child_and_custom_name(app, csrf, client):
    exempt_parent = Blueprint("exempt_parent", __name__, url_prefix="/exempt")
    protected_parent = Blueprint("protected_parent", __name__, url_prefix="/protected")
    shared_child = Blueprint("shared", __name__, url_prefix="/shared")

    @shared_child.route("/", methods=["POST"])
    def shared_view():
        pass

    exempt_parent.register_blueprint(shared_child)
    protected_parent.register_blueprint(shared_child)
    csrf.exempt(exempt_parent)
    app.register_blueprint(exempt_parent, name="custom_exempt")
    app.register_blueprint(protected_parent)

    assert client.post("/exempt/shared/").status_code == 200
    assert client.post("/protected/shared/").status_code == 400


def test_exempt_blueprint_does_not_exempt_unrelated_alias(app, csrf, client):
    parent = Blueprint("parent", __name__)
    child = Blueprint("child", __name__)

    @child.route("/", methods=["POST"])
    def child_view():
        pass

    parent.register_blueprint(child, name="nested", url_prefix="/nested")
    csrf.exempt(parent)
    app.register_blueprint(parent)
    app.register_blueprint(child, name="parent.other", url_prefix="/other")

    assert client.post("/nested/").status_code == 200
    assert client.post("/other/").status_code == 400


def test_error_handler(app, client):
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        return e.description.lower()

    response = client.post("/")
    assert response.get_data(as_text=True) == "the csrf token is missing."


def test_validate_error_logged(client, monkeypatch):
    from flask_wtf.csrf import logger

    messages = []

    def assert_info(message):
        messages.append(message)

    monkeypatch.setattr(logger, "info", assert_info)

    client.post("/")
    assert len(messages) == 1
    assert messages[0] == "The CSRF token is missing."
