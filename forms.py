from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length, Regexp

class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(),
        Length(min=3, max=20)
    ])

    email = StringField('Email', validators=[
        DataRequired(),
        Email()
    ])

    password = PasswordField('Password', validators=[
        DataRequired(),
        Length(min=6)
    ])

    submit = SubmitField('Register')


class LoginForm(FlaskForm):
    email = StringField('Email', validators=[
        DataRequired(),
        Email()
    ])

    password = PasswordField('Password', validators=[
        DataRequired()
    ])

    submit = SubmitField('Login')


class ContactForm(FlaskForm):
    name = StringField('Name', validators=[
        DataRequired(),
        Regexp(r'^[a-zA-Z ]+$', message="Only letters allowed")
    ])

    phone = StringField('Phone', validators=[
        DataRequired(),
        Regexp(r'^[0-9]+$', message="Only numbers allowed")
    ])

    submit = SubmitField('Add Contact')