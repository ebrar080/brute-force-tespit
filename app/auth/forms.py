from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, EqualTo, Email, ValidationError
from app.models import User


class RegistrationForm(FlaskForm):
    company_name = StringField("Şirket adı", validators=[DataRequired("Şirket adı gereklidir."), Length(min=2, max=160, message="Şirket adı 2-160 karakter arasında olmalıdır.")])
    full_name = StringField("Ad ve soyad", validators=[DataRequired("Ad ve soyad gereklidir."), Length(min=2, max=160, message="Ad ve soyad 2-160 karakter arasında olmalıdır.")])
    email = StringField("E-posta adresi", validators=[DataRequired("E-posta adresi gereklidir."), Email(message="Geçerli bir e-posta adresi giriniz."), Length(max=255)])
    username = StringField("Kullanıcı adı", validators=[DataRequired("Kullanıcı adı gereklidir."), Length(min=3, max=80, message="Kullanıcı adı 3-80 karakter arasında olmalıdır.")])
    password = PasswordField("Parola", validators=[DataRequired("Parola gereklidir."), Length(min=8, max=255, message="Parola 8-255 karakter arasında olmalıdır.")])
    confirm_password = PasswordField("Parola doğrulama", validators=[DataRequired("Parola doğrulama gereklidir."), EqualTo("password", message="Parolalar eşleşmiyor.")])
    submit = SubmitField("Kayıt Ol")

    def validate_username(self, field):
        if User.query.filter_by(username=field.data.strip()).first():
            raise ValidationError("Bu kullanıcı adı zaten kullanılıyor.")

    def validate_email(self, field):
        if User.query.filter_by(email=field.data.strip().lower()).first():
            raise ValidationError("Bu e-posta adresi zaten kullanılıyor.")


class LoginForm(FlaskForm):
    username = StringField("Kullanıcı adı veya e-posta", validators=[DataRequired("Kullanıcı adı veya e-posta gereklidir."), Length(max=255, message="En fazla 255 karakter olabilir.")])
    password = PasswordField("Parola", validators=[DataRequired("Parola gereklidir."), Length(max=255, message="Parola en fazla 255 karakter olabilir.")])
    submit = SubmitField("Giriş Yap")


class IntegrationForm(FlaskForm):
    name = StringField("Uygulama adı", validators=[DataRequired("Uygulama adı gereklidir."), Length(min=2, max=160)])
    domain = StringField("Web sitesi adresi", validators=[DataRequired("Web sitesi adresi gereklidir."), Length(min=8, max=255)])
    submit = SubmitField("Uygulamayı Ekle")


class ProfileSettingsForm(FlaskForm):
    full_name = StringField("Ad ve soyad", validators=[DataRequired(), Length(min=2, max=160)])
    email = StringField("E-posta adresi", validators=[DataRequired(), Email(), Length(max=255)])
    submit = SubmitField("Hesap bilgilerini kaydet")
