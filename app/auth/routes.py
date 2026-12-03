from flask import Blueprint, flash, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app import db
from app.auth.forms import LoginForm, RegistrationForm
from app.models import Organization, User
from app.security import consume_limit


auth_bp = Blueprint("auth", __name__, url_prefix="")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.overview"))

    form = RegistrationForm()
    if form.validate_on_submit():
        company_name = form.company_name.data.strip()
        if Organization.query.filter(db.func.lower(Organization.name) == company_name.lower()).first():
            flash("Bu şirket adı zaten kayıtlı.", "danger")
            return render_template("auth/register.html", form=form)

        organization = Organization(name=company_name)
        user = User(
            organization=organization,
            full_name=form.full_name.data.strip(),
            username=form.username.data.strip(),
            email=form.email.data.strip().lower(),
            role="organization_admin",
        )
        user.set_password(form.password.data)
        db.session.add_all([organization, user])
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            flash("Kayıt kaydedilirken beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.", "danger")
            return render_template("auth/register.html", form=form)

        flash("Şirketiniz ve yönetici hesabınız oluşturuldu. Giriş yapabilirsiniz.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.overview"))

    form = LoginForm()
    if form.validate_on_submit():
        identity = form.username.data.strip()
        retry_after = consume_limit("login-ip", request.remote_addr or "unknown", 10, 60)
        if retry_after is None:
            retry_after = consume_limit("login-identity", identity.lower(), 10, 60)
        if retry_after is not None:
            flash("Çok fazla giriş denemesi. Biraz sonra tekrar deneyin.", "warning")
            response = make_response(render_template("auth/login.html", form=form), 429)
            response.headers["Retry-After"] = str(retry_after)
            return response
        user = User.query.filter(
            db.or_(User.username == identity, User.email == identity.lower())
        ).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            flash("Giriş başarılı.", "success")
            return redirect(url_for("dashboard.overview"))
        flash("Kullanıcı adı/e-posta veya parola hatalı.", "danger")

    return render_template("auth/login.html", form=form)


@auth_bp.post("/logout")
@login_required
def logout():
    logout_user()
    flash("Oturumunuz kapatıldı.", "success")
    return redirect(url_for("auth.login"))
