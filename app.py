import os
import json

from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import (
    LoginManager,
    login_user,
    login_required,
    logout_user,
    current_user,
)
from dotenv import load_dotenv
import stripe

from models import db, User, Audit, AuditEvent
from forms import RegisterForm, LoginForm, AuditForm
from security import risk_score

load_dotenv()


def create_app() -> Flask:
    app = Flask(__name__)

    # Core config
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-change-me")
    app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///app.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # Init extensions
    db.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.init_app(app)

    # Stripe
    stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "")

    @login_manager.user_loader
    def load_user(user_id: str):
        return User.query.get(int(user_id))

    def log_event(action: str, user_id=None):
        """Basic audit logging with best-effort IP capture."""
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        ev = AuditEvent(user_id=user_id, action=action, ip=ip)
        db.session.add(ev)
        db.session.commit()

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        form = RegisterForm()
        if form.validate_on_submit():
            email = form.email.data.lower().strip()

            if User.query.filter_by(email=email).first():
                flash("Email already registered. Please login.", "warning")
                return redirect(url_for("login"))

            u = User(email=email)
            u.set_password(form.password.data)
            db.session.add(u)
            db.session.commit()

            log_event("user_registered", user_id=u.id)
            flash("Account created. Please login.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form=form)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        form = LoginForm()
        if form.validate_on_submit():
            email = form.email.data.lower().strip()
            u = User.query.filter_by(email=email).first()

            if not u or not u.check_password(form.password.data):
                log_event("login_failed")
                flash("Invalid credentials.", "danger")
                return redirect(url_for("login"))

            login_user(u)
            log_event("login_success", user_id=u.id)
            return redirect(url_for("dashboard"))

        return render_template("login.html", form=form)

    @app.route("/logout")
    @login_required
    def logout():
        log_event("logout", user_id=current_user.id)
        logout_user()
        return redirect(url_for("index"))

    @app.route("/dashboard", methods=["GET", "POST"])
    @login_required
    def dashboard():
        form = AuditForm()
        result = None

        if form.validate_on_submit():
            pw = form.password_sample.data

            # DEFENSIVE CONTROL: Never store plaintext password samples.
            # Only store derived metrics/results.
            result = risk_score(pw)

            a = Audit(user_id=current_user.id, result_json=json.dumps(result))
            db.session.add(a)
            db.session.commit()

            log_event("audit_run", user_id=current_user.id)
            flash("Audit completed.", "success")

        return render_template("dashboard.html", form=form, result=result)

    @app.route("/pricing")
    def pricing():
        return render_template("pricing.html")

    @app.route("/create-checkout-session", methods=["POST"])
    @login_required
    def create_checkout_session():
        """
        Creates a Stripe Checkout Session in TEST mode.
        For class submission: this is enough to demonstrate credit card payment flow.
        """
        price_id = os.getenv("STRIPE_PRICE_ID")
        if not price_id:
            flash("Stripe is not configured (missing STRIPE_PRICE_ID).", "danger")
            return redirect(url_for("pricing"))

        try:
            session = stripe.checkout.Session.create(
                mode="subscription",
                line_items=[{"price": price_id, "quantity": 1}],
                success_url=url_for("payment_success", _external=True),
                cancel_url=url_for("pricing", _external=True),
                customer_email=current_user.email,
            )
        except Exception as e:
            flash(f"Stripe error: {str(e)}", "danger")
            return redirect(url_for("pricing"))

        log_event("stripe_checkout_created", user_id=current_user.id)
        return redirect(session.url, code=303)

    @app.route("/payment-success")
    @login_required
    def payment_success():
        """
        Demo success page. In production, you'd verify subscription status via webhook.
        """
        log_event("payment_success_page", user_id=current_user.id)
        return render_template("payment_success.html")

    @app.route("/admin")
    @login_required
    def admin():
        if current_user.role != "admin":
            log_event("admin_access_denied", user_id=current_user.id)
            flash("Access denied.", "danger")
            return redirect(url_for("dashboard"))

        users = User.query.order_by(User.created_at.desc()).all()
        audits = Audit.query.order_by(Audit.created_at.desc()).limit(20).all()
        events = AuditEvent.query.order_by(AuditEvent.created_at.desc()).limit(50).all()

        log_event("admin_view", user_id=current_user.id)
        return render_template("admin.html", users=users, audits=audits, events=events)

    return app


# Create the app
app = create_app()

# ✅ Flask 3.x compatible initialization (replaces before_first_request)
with app.app_context():
    db.create_all()

    # Auto-create admin from environment variables if provided
    admin_email = os.getenv("ADMIN_EMAIL")
    admin_pass = os.getenv("ADMIN_PASSWORD")

    if admin_email and admin_pass:
        existing = User.query.filter_by(email=admin_email.lower().strip()).first()
        if not existing:
            admin_user = User(
                email=admin_email.lower().strip(),
                role="admin",
                is_pro=True,
            )
            admin_user.set_password(admin_pass)
            db.session.add(admin_user)
            db.session.commit()


if __name__ == "__main__":
    app.run(debug=True)