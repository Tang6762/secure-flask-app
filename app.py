from flask import Flask, render_template, redirect, url_for, session, flash, request, abort
from config import Config
from models import db, User, Contact
from forms import RegisterForm, LoginForm, ContactForm
from flask_bcrypt import Bcrypt

# Security imports
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from functools import wraps
import os
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
bcrypt = Bcrypt(app)

# -------------------------
# 🔐 Security Headers (Lab 8)
# -------------------------
Talisman(app, content_security_policy=None, force_https=False)

# -------------------------
# 🚫 Rate Limiting (Lab 8)
# -------------------------
limiter = Limiter(get_remote_address, app=app)

# -------------------------
# 📁 File Upload Config (Lab 8)
# -------------------------
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

# Ensure uploads folder exists
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# -------------------------
# 🔐 RBAC (Admin Only)
# -------------------------
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = db.session.get(User, session.get('user_id'))

        if not user or not user.is_admin:
            abort(403)

        return f(*args, **kwargs)
    return decorated_function

# -------------------------
# Create DB
# -------------------------
with app.app_context():
    db.create_all()

# -------------------------
# Secure Error Handling
# -------------------------
@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", message="Page not found"), 404

@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", message="Something went wrong"), 500

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", message="Access denied"), 403

# -------------------------
# Register
# -------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()

    if form.validate_on_submit():
        hashed_pw = bcrypt.generate_password_hash(form.password.data[:72]).decode('utf-8')

        user = User(
            username=form.username.data,
            email=form.email.data,
            password=hashed_pw
        )

        db.session.add(user)
        db.session.commit()

        flash("Account created!")
        return redirect(url_for('login'))

    return render_template('register.html', form=form)

# -------------------------
# Login (RATE LIMITED)
# -------------------------
@app.route('/', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if user and bcrypt.check_password_hash(user.password, form.password.data[:72]):
            session['user_id'] = user.id
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid credentials")

    return render_template('login.html', form=form)

# -------------------------
# Dashboard
# -------------------------
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    contacts = Contact.query.filter_by(user_id=session['user_id']).all()
    return render_template('dashboard.html', contacts=contacts)

# -------------------------
# Add Contact
# -------------------------
@app.route('/add', methods=['GET', 'POST'])
def add_contact():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    form = ContactForm()

    if form.validate_on_submit():
        contact = Contact(
            name=form.name.data,
            phone=form.phone.data,
            user_id=session['user_id']
        )

        db.session.add(contact)
        db.session.commit()

        flash("Contact added!")
        return redirect(url_for('dashboard'))

    return render_template('add_contact.html', form=form)

# -------------------------
# DELETE Contact
# -------------------------
@app.route('/delete/<int:id>')
def delete(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    contact = Contact.query.get_or_404(id)

    if contact.user_id != session['user_id']:
        flash("Unauthorized action!")
        return redirect(url_for('dashboard'))

    db.session.delete(contact)
    db.session.commit()

    flash("Contact deleted!")
    return redirect(url_for('dashboard'))

# -------------------------
# UPDATE Contact
# -------------------------
@app.route('/update/<int:id>', methods=['GET', 'POST'])
def update(id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    contact = Contact.query.get_or_404(id)

    if contact.user_id != session['user_id']:
        flash("Unauthorized action!")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        contact.name = request.form.get('name')
        contact.phone = request.form.get('phone')

        db.session.commit()

        flash("Contact updated!")
        return redirect(url_for('dashboard'))

    return render_template('update_contact.html', contact=contact)

# -------------------------
# 📁 File Upload Route
# -------------------------
@app.route('/upload', methods=['GET', 'POST'])
def upload_file():
    if request.method == 'POST':

        # Prevent crash if no file
        if 'file' not in request.files:
            flash("No file selected")
            return redirect(request.url)

        file = request.files['file']

        # Prevent empty filename
        if file.filename == '':
            flash("No file selected")
            return redirect(request.url)

        # Validate file type
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))

            flash("File uploaded successfully!")
            return redirect(url_for('upload_file'))

        else:
            flash("Invalid file type!")

    return render_template('upload.html')

# -------------------------
# 🔐 Admin Panel (RBAC)
# -------------------------
@app.route('/admin')
@admin_required
def admin_panel():
    return "Admin Only Area"

# -------------------------
# Logout
# -------------------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# -------------------------
# Run App
# -------------------------
if __name__ == '__main__':
    app.run(debug=False)