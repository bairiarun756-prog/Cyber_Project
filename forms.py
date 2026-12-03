"""WTForms definitions with CSRF protection and input validation."""

from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp


class RegistrationForm(FlaskForm):
    """User registration form with strong validation."""

    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120, message="Full name must be between 2 and 120 characters."),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    accept_terms = BooleanField(
        "I agree to the Terms & Conditions and Security Policy",
        validators=[DataRequired(message="You must accept the Terms & Conditions.")],
    )
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):
    """User login form with email, password, and remember-me option."""

    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required."), Length(max=128)],
    )
    remember_me = BooleanField("Remember me for 7 days")
    submit = SubmitField("Sign In")


class OTPVerificationForm(FlaskForm):
    """Six-digit OTP verification form."""

    otp_code = StringField(
        "6-Digit OTP Code",
        validators=[
            DataRequired(message="Please enter the 6-digit OTP code."),
            Regexp(r"^\d{6}$", message="OTP must be exactly 6 numeric digits."),
        ],
    )
    submit = SubmitField("Verify & Continue")


class ForgotPasswordForm(FlaskForm):
    """Password reset request form."""

    email = StringField(
        "Registered Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    submit = SubmitField("Send Reset Link")


class ResetPasswordForm(FlaskForm):
    """Set new password using a verified reset token."""

    password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Update Password")


class ProfileUpdateForm(FlaskForm):
    """Allow authenticated users to update their display name."""

    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name cannot be empty."),
            Length(min=2, max=120, message="Full name must be between 2 and 120 characters."),
        ],
    )
    submit = SubmitField("Save Profile")


class ChangePasswordForm(FlaskForm):
    """Allow authenticated users to rotate their password."""

    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(message="Current password is required.")],
    )
    new_password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("new_password", message="New passwords do not match."),
        ],
    )
    submit = SubmitField("Change Password")
