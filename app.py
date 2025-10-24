from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from authlib.integrations.flask_client import OAuth
import sqlite3
import secrets
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from functools import wraps

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


# Configuration pour Google OAuth
app.config['GOOGLE_CLIENT_ID'] = 'VOTRE_CLIENT_ID_GOOGLE'
app.config['GOOGLE_CLIENT_SECRET'] = 'VOTRE_CLIENT_SECRET_GOOGLE'

# Credentials pour le back-office (à modifier selon vos besoins)
ADMIN_USERNAME = 'admin'
ADMIN_PASSWORD = 'admin123'

oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=app.config['GOOGLE_CLIENT_ID'],
    client_secret=app.config['GOOGLE_CLIENT_SECRET'],
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'}
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'


# Données de la sidebar
sidebar_items = [
    {
        'label': 'Accueil',
        'url': '/',
        'icon': 'bx-grid-alt',
        'children': []
    },
    {
        'label': 'Gestion',
        'url': '#',
        'icon': 'bx bx-user',
        'children': []
    },        
    {
        'label': 'Paramètres',
        'url': '/settings',
        'icon': 'bx-folder',
        'children': []
    }
]

# Configuration de la base de données
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT,
            name TEXT,
            google_id TEXT UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            token TEXT UNIQUE NOT NULL,
            expiry TIMESTAMP NOT NULL,
            used BOOLEAN DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.commit()
    conn.close()

class User(UserMixin):
    def __init__(self, id, email, name):
        self.id = id
        self.email = email
        self.name = name

@login_manager.user_loader
def load_user(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, email, name FROM users WHERE id = ?', (user_id,))
    user_data = cursor.fetchone()
    conn.close()
    
    if user_data:
        return User(user_data[0], user_data[1], user_data[2])
    return None

# Décorateur pour protéger les routes admin
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_logged_in' not in session:
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
def index():
    return render_template('index.html',sidebar_items=sidebar_items)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        name = request.form.get('name')
        
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        
        # Vérifier si l'email existe déjà
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        if cursor.fetchone():
            conn.close()
            flash('Cet email est déjà utilisé', 'error')
            return redirect(url_for('register'))
        
        # Créer le nouvel utilisateur
        hashed_password = generate_password_hash(password)
        cursor.execute('INSERT INTO users (email, password, name) VALUES (?, ?, ?)',
                      (email, hashed_password, name))
        conn.commit()
        conn.close()
        
        flash('Inscription réussie ! Vous pouvez maintenant vous connecter.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        remember = request.form.get('remember', False)  # Checkbox "Se souvenir de moi"
        
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('SELECT id, email, password, name FROM users WHERE email = ?', (email,))
        user_data = cursor.fetchone()
        
        if user_data and check_password_hash(user_data[2], password):
            # Mise à jour de la dernière connexion
            cursor.execute('UPDATE users SET last_login = ? WHERE id = ?',
                         (datetime.now(), user_data[0]))
            conn.commit()
            conn.close()
            
            user = User(user_data[0], user_data[1], user_data[3])
            # Activer remember me pour garder l'utilisateur connecté
            login_user(user, remember=True)
            session.permanent = True
            flash('Connexion réussie !', 'success')
            return redirect(url_for('dashboard'))
        
        conn.close()
        flash('Email ou mot de passe incorrect', 'error')
        return redirect(url_for('login'))
    
    return render_template('login.html')

@app.route('/login/google')
def google_login():
    redirect_uri = url_for('google_callback', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/login/google/callback')
def google_callback():
    token = google.authorize_access_token()
    user_info = token.get('userinfo')
    
    if user_info:
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        
        # Vérifier si l'utilisateur existe déjà
        cursor.execute('SELECT id, email, name FROM users WHERE google_id = ?', (user_info['sub'],))
        user_data = cursor.fetchone()
        
        if not user_data:
            # Créer un nouveau compte
            cursor.execute('INSERT INTO users (email, name, google_id, last_login) VALUES (?, ?, ?, ?)',
                         (user_info['email'], user_info['name'], user_info['sub'], datetime.now()))
            conn.commit()
            user_id = cursor.lastrowid
            user = User(user_id, user_info['email'], user_info['name'])
        else:
            # Mettre à jour la dernière connexion
            cursor.execute('UPDATE users SET last_login = ? WHERE id = ?',
                         (datetime.now(), user_data[0]))
            conn.commit()
            user = User(user_data[0], user_data[1], user_data[2])
        
        conn.close()
        # Garder l'utilisateur connecté avec remember=True
        login_user(user, remember=True)
        session.permanent = True
        flash('Connexion via Google réussie !', 'success')
        return redirect(url_for('dashboard'))
    
    flash('Erreur lors de la connexion avec Google', 'error')
    return redirect(url_for('login'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        
        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        user_data = cursor.fetchone()
        
        if user_data:
            # Générer un token de réinitialisation
            token = secrets.token_urlsafe(32)
            expiry = datetime.now() + timedelta(hours=1)
            
            cursor.execute('INSERT INTO reset_tokens (user_id, token, expiry) VALUES (?, ?, ?)',
                         (user_data[0], token, expiry))
            conn.commit()
            
            # Note: Dans un environnement de production, envoyez un email ici
            # Pour le développement, on affiche juste un message
            flash(f'Un lien de réinitialisation a été généré. Token: {token}', 'info')
            flash(f'Utilisez ce lien: {url_for("reset_password", token=token, _external=True)}', 'info')
        else:
            # Pour la sécurité, on affiche le même message même si l'email n'existe pas
            flash('Si cet email existe, un lien de réinitialisation a été envoyé.', 'info')
        
        conn.close()
        return redirect(url_for('login'))
    
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # Vérifier le token
    cursor.execute('''
        SELECT user_id, expiry, used FROM reset_tokens 
        WHERE token = ? AND used = 0
    ''', (token,))
    token_data = cursor.fetchone()
    
    if not token_data:
        conn.close()
        flash('Token invalide ou déjà utilisé', 'error')
        return redirect(url_for('login'))
    
    expiry = datetime.strptime(token_data[1], '%Y-%m-%d %H:%M:%S.%f')
    if datetime.now() > expiry:
        conn.close()
        flash('Le token a expiré', 'error')
        return redirect(url_for('forgot_password'))
    
    if request.method == 'POST':
        new_password = request.form.get('password')
        
        # Mettre à jour le mot de passe
        hashed_password = generate_password_hash(new_password)
        cursor.execute('UPDATE users SET password = ? WHERE id = ?',
                     (hashed_password, token_data[0]))
        
        # Marquer le token comme utilisé
        cursor.execute('UPDATE reset_tokens SET used = 1 WHERE token = ?', (token,))
        conn.commit()
        conn.close()
        
        flash('Votre mot de passe a été réinitialisé avec succès', 'success')
        return redirect(url_for('login'))
    
    conn.close()
    return render_template('reset_password.html', token=token)

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user,sidebar_items=sidebar_items)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Vous avez été déconnecté', 'info')
    return redirect(url_for('index'))

# Routes du back-office admin
@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session['admin_logged_in'] = True
            flash('Connexion administrateur réussie', 'success')
            return redirect(url_for('admin_dashboard'))
        
        flash('Identifiants administrateur incorrects', 'error')
        return redirect(url_for('admin_login'))
    
    return render_template('admin_login.html')

@app.route('/admin/logout')
def admin_logout():
    session.pop('admin_logged_in', None)
    flash('Déconnexion administrateur', 'info')
    return redirect(url_for('index'))

@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT id, email, name, google_id, created_at, last_login 
        FROM users 
        ORDER BY created_at DESC
    ''')
    users = cursor.fetchall()
    conn.close()
    
    return render_template('admin_dashboard.html', users=users)

@app.route('/admin/user/delete/<int:user_id>', methods=['POST'])
@admin_required
def admin_delete_user(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
    cursor.execute('DELETE FROM reset_tokens WHERE user_id = ?', (user_id,))
    conn.commit()
    conn.close()
    
    flash('Utilisateur supprimé avec succès', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/user/reset-password/<int:user_id>', methods=['POST'])
@admin_required
def admin_reset_user_password(user_id):
    new_password = request.form.get('new_password')
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    hashed_password = generate_password_hash(new_password)
    cursor.execute('UPDATE users SET password = ? WHERE id = ?', (hashed_password, user_id))
    conn.commit()
    conn.close()
    
    flash('Mot de passe réinitialisé avec succès', 'success')
    return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5010)
