# combined_advanced_accounting_system.py
from flask import Flask, request, jsonify, render_template_string, g, session, redirect, url_for
import sqlite3
import json
from datetime import datetime
import os
from contextlib import contextmanager
import math
import re
import hashlib
import csv

app = Flask(__name__)
app.secret_key = 'combined-advanced-accounting-system-2024'

# ==================== USER AUTHENTICATION SYSTEM ====================


class UserManager:
    def __init__(self):
        self.users_folder = "user_data"
        self.setup_folders()

    def setup_folders(self):
        """Create necessary folders for user data and logs"""
        if not os.path.exists(self.users_folder):
            os.makedirs(self.users_folder)

        # Create user logs folder
        self.user_logs_folder = os.path.join(self.users_folder, "user_logs")
        if not os.path.exists(self.user_logs_folder):
            os.makedirs(self.user_logs_folder)

    def hash_password(self, password):
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()

    def create_user(self, username, password, email):
        """Create new user account"""
        user_file = os.path.join(self.users_folder, f"{username}.json")

        if os.path.exists(user_file):
            return False, "Username already exists"

        user_data = {
            'username': username,
            'password_hash': self.hash_password(password),
            'email': email,
            'created_at': datetime.now().isoformat(),
            'last_login': None
        }

        try:
            with open(user_file, 'w', encoding='utf-8') as f:
                json.dump(user_data, f, ensure_ascii=False, indent=2)

            # Create user log files
            self.create_user_log_files(username)
            return True, "User created successfully"
        except Exception as e:
            return False, f"Error creating user: {str(e)}"

    def create_user_log_files(self, username):
        """Create log files for a new user"""
        log_files = [
            f'user_actions_{username}.csv',
            f'financial_activities_{username}.csv',
            f'security_events_{username}.csv',
            f'system_usage_{username}.csv'
        ]

        for log_file in log_files:
            file_path = os.path.join(self.user_logs_folder, log_file)
            if not os.path.exists(file_path):
                with open(file_path, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    if 'user_actions' in log_file:
                        writer.writerow(
                            ['timestamp', 'username', 'action_type', 'description', 'ip_address'])
                    elif 'financial_activities' in log_file:
                        writer.writerow(['timestamp', 'username', 'activity_type',
                                        'amount', 'account', 'category', 'description'])
                    elif 'security_events' in log_file:
                        writer.writerow(
                            ['timestamp', 'username', 'event_type', 'description', 'ip_address'])
                    elif 'system_usage' in log_file:
                        writer.writerow(
                            ['timestamp', 'username', 'module', 'duration_seconds', 'actions_count'])

    def verify_user(self, username, password):
        """Verify user credentials"""
        user_file = os.path.join(self.users_folder, f"{username}.json")

        if not os.path.exists(user_file):
            return False, "User not found"

        try:
            with open(user_file, 'r', encoding='utf-8') as f:
                user_data = json.load(f)

            if user_data['password_hash'] == self.hash_password(password):
                # Update last login
                user_data['last_login'] = datetime.now().isoformat()
                with open(user_file, 'w', encoding='utf-8') as f:
                    json.dump(user_data, f, ensure_ascii=False, indent=2)
                return True, "Login successful"
            else:
                return False, "Invalid password"

        except Exception as e:
            return False, f"Error verifying user: {str(e)}"

    def log_user_action(self, username, action_type, description, ip_address=None):
        """Log user actions"""
        try:
            log_file = os.path.join(
                self.user_logs_folder, f'user_actions_{username}.csv')
            timestamp = datetime.now().isoformat()

            with open(log_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(
                    [timestamp, username, action_type, description, ip_address])
        except Exception as e:
            print(f"Error logging user action: {e}")

    def log_financial_activity(self, username, activity_type, amount=None, account=None, category=None, description=None):
        """Log financial activities"""
        try:
            log_file = os.path.join(
                self.user_logs_folder, f'financial_activities_{username}.csv')
            timestamp = datetime.now().isoformat()

            with open(log_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(
                    [timestamp, username, activity_type, amount, account, category, description])
        except Exception as e:
            print(f"Error logging financial activity: {e}")

    def log_security_event(self, username, event_type, description, ip_address=None):
        """Log security events"""
        try:
            log_file = os.path.join(
                self.user_logs_folder, f'security_events_{username}.csv')
            timestamp = datetime.now().isoformat()

            with open(log_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(
                    [timestamp, username, event_type, description, ip_address])
        except Exception as e:
            print(f"Error logging security event: {e}")

    def log_system_usage(self, username, module, duration_seconds, actions_count):
        """Log system usage"""
        try:
            log_file = os.path.join(
                self.user_logs_folder, f'system_usage_{username}.csv')
            timestamp = datetime.now().isoformat()

            with open(log_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([timestamp, username, module,
                                duration_seconds, actions_count])
        except Exception as e:
            print(f"Error logging system usage: {e}")


# Initialize user manager
user_manager = UserManager()

# ==================== AUTHENTICATION ROUTES ====================


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        success, message = user_manager.verify_user(username, password)

        if success:
            session['user_id'] = username
            session['username'] = username

            # Log login
            user_manager.log_user_action(
                username, 'login', 'User logged in', request.remote_addr)
            user_manager.log_security_event(
                username, 'login_success', 'Successful login', request.remote_addr)

            return redirect('/')
        else:
            user_manager.log_security_event(
                username, 'login_failed', f'Failed login: {message}', request.remote_addr)
            return f'''
            <script>
                alert("{message}");
                window.location.href = "/login";
            </script>
            '''

    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Login</title>
        <style>
            body { font-family: Arial; background: #f0f0f0; display: flex; justify-content: center; align-items: center; height: 100vh; }
            .login-box { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
            input { display: block; width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 5px; }
            button { background: #007bff; color: white; padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; }
        </style>
    </head>
    <body>
        <div class="login-box">
            <h2>Login</h2>
            <form method="POST">
                <input type="text" name="username" placeholder="Username" required>
                <input type="password" name="password" placeholder="Password" required>
                <button type="submit">Login</button>
            </form>
            <p><a href="/register">Register new account</a></p>
        </div>
    </body>
    </html>
    '''


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('email')

        success, message = user_manager.create_user(username, password, email)

        if success:
            user_manager.log_security_event(
                username, 'registration', 'New user registered', request.remote_addr)
            return f'''
            <script>
                alert("{message}");
                window.location.href = "/login";
            </script>
            '''
        else:
            return f'''
            <script>
                alert("{message}");
                window.location.href = "/register";
            </script>
            '''

    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Register</title>
        <style>
            body { font-family: Arial; background: #f0f0f0; display: flex; justify-content: center; align-items: center; height: 100vh; }
            .register-box { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
            input { display: block; width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 5px; }
            button { background: #28a745; color: white; padding: 10px 20px; border: none; border-radius: 5px; cursor: pointer; }
        </style>
    </head>
    <body>
        <div class="register-box">
            <h2>Register</h2>
            <form method="POST">
                <input type="text" name="username" placeholder="Username" required>
                <input type="email" name="email" placeholder="Email" required>
                <input type="password" name="password" placeholder="Password" required>
                <button type="submit">Register</button>
            </form>
            <p><a href="/login">Back to Login</a></p>
        </div>
    </body>
    </html>
    '''


@app.route('/logout')
def logout():
    if 'username' in session:
        user_manager.log_user_action(
            session['username'], 'logout', 'User logged out', request.remote_addr)
        session.clear()
    return redirect('/login')

# ==================== AUTHENTICATION MIDDLEWARE ====================


@app.before_request
def require_login():
    if request.endpoint not in ['login', 'register', 'static'] and 'username' not in session:
        return redirect('/login')

    if 'username' in session and request.endpoint not in ['login', 'register', 'static', 'logout']:
        user_manager.log_user_action(
            session['username'],
            'page_access',
            f'Accessed {request.path}',
            request.remote_addr
        )


# ==================== DATABASE SETUP ====================
DATABASE = 'combined_advanced_accounting.db'


def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()

        # حذف جداول قبلی اگر وجود دارند
        db.execute('DROP TABLE IF EXISTS transactions')
        db.execute('DROP TABLE IF EXISTS accounts')
        db.execute('DROP TABLE IF EXISTS categories')
        db.execute('DROP TABLE IF EXISTS settings')
        db.execute('DROP TABLE IF EXISTS ai_analysis_requests')
        db.execute('DROP TABLE IF EXISTS calculator_history')

        # ایجاد جدول تنظیمات کاربر
        db.execute('''
            CREATE TABLE settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT UNIQUE NOT NULL,
                value TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ایجاد جدول حساب‌ها با ساختار پیشرفته
        db.execute('''
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                account_type TEXT NOT NULL,
                initial_balance REAL DEFAULT 0,
                current_balance REAL DEFAULT 0,
                color TEXT DEFAULT '#3498db',
                is_active BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ایجاد جدول دسته‌بندی‌ها با قابلیت‌های پیشرفته
        db.execute('''
            CREATE TABLE categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category_type TEXT CHECK(category_type IN ('income', 'expense', 'both')),
                color TEXT DEFAULT '#666666',
                icon TEXT DEFAULT '📊',
                is_active BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ایجاد جدول تراکنش‌ها با پشتیبانی از انتقال
        db.execute('''
            CREATE TABLE transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                from_account_id INTEGER,
                to_account_id INTEGER,
                account_id INTEGER,
                amount REAL NOT NULL,
                category_id INTEGER,
                category TEXT,
                description TEXT,
                transaction_type TEXT CHECK(transaction_type IN ('income', 'expense', 'transfer')),
                type TEXT CHECK(type IN ('income', 'expense')),
                date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (from_account_id) REFERENCES accounts (id),
                FOREIGN KEY (to_account_id) REFERENCES accounts (id),
                FOREIGN KEY (category_id) REFERENCES categories (id),
                FOREIGN KEY (account_id) REFERENCES accounts (id)
            )
        ''')

        # ایجاد جدول درخواست‌های تحلیل هوش مصنوعی
        db.execute('''
            CREATE TABLE ai_analysis_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chart_description TEXT NOT NULL,
                analysis_result TEXT,
                prediction_type TEXT,
                confidence_level REAL,
                analysis_type TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # ایجاد جدول تاریخچه ماشین حساب
        db.execute('''
            CREATE TABLE calculator_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                expression TEXT NOT NULL,
                result TEXT NOT NULL,
                calculation_type TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # حساب‌های پیش‌فرض ترکیبی
        default_accounts = [
            ('نقد', 'cash', 1000000, '#27ae60'),
            ('بانک', 'bank', 5000000, '#3498db'),
            ('صندوق', 'asset', 1000000, '#27ae60'),
            ('حساب بانکی', 'bank', 5000000, '#3498db'),
        ]

        for name, acc_type, balance, color in default_accounts:
            db.execute(
                'INSERT INTO accounts (name, account_type, initial_balance, current_balance, color) VALUES (?, ?, ?, ?, ?)',
                (name, acc_type, balance, balance, color)
            )

        # دسته‌بندی‌های پیش‌فرض ترکیبی
        default_categories = [
            ('فروش', 'income', '#2ecc71', '💰'),
            ('خدمات', 'income', '#27ae60', '🛠️'),
            ('حقوق', 'expense', '#e74c3c', '👨‍💼'),
            ('اجاره', 'expense', '#f39c12', '🏢'),
            ('مواد', 'expense', '#e67e22', '📦'),
            ('متفرقه', 'both', '#95a5a6', '📊'),
            ('تبلیغات', 'expense', '#9b59b6', '📢'),
            ('حمل و نقل', 'expense', '#34495e', '🚚'),
        ]

        for name, cat_type, color, icon in default_categories:
            db.execute(
                'INSERT INTO categories (name, category_type, color, icon) VALUES (?, ?, ?, ?)',
                (name, cat_type, color, icon)
            )

        # تنظیمات پیش‌فرض
        db.execute(
            'INSERT INTO settings (key, value) VALUES (?, ?)',
            ('manual_total_balance', '0')
        )

        db.commit()

# ==================== AI ANALYSIS MODULE ====================


class FinancialAIAnalyzer:
    def __init__(self):
        self.positive_keywords = [
            'رشد', 'افزایش', 'سود', 'مثبت', 'بهبود', 'صعود', 'بالا', 'قوی', 'خوب',
            'ارزش', 'منفعت', 'پیشرفت', 'توسعه', 'موفق', 'سرمایه‌گذاری', 'بازدهی',
            'پرفروش', 'مطلوب', 'عالی', 'برجسته', 'تضمین', 'مطمئن', 'امیدوارکننده'
        ]

        self.negative_keywords = [
            'کاهش', 'ضرر', 'منفی', 'افت', 'نزول', 'پایین', 'ضعیف', 'بد',
            'ریسک', 'مشکل', 'هشدار', 'نگرانی', 'شکست', 'بحران', 'وام', 'بدهی',
            'ناامیدکننده', 'ضعیف', 'مخاطره', 'ناپایدار', 'مشکوک', 'نامطمئن'
        ]

        self.financial_terms = [
            'سود', 'ضرر', 'درآمد', 'هزینه', 'سرمایه', 'نقدینگی', 'بازار', 'سهام',
            'اوراق', 'ارز', 'طلا', 'مسکن', 'سرمایه‌گذاری', 'بازده', 'ریسک'
        ]

    def analyze_chart_description(self, description, analysis_type='general'):
        """تحلیل توصیف نمودار و پیش‌بینی سود/ضرر"""

        # تحلیل کلمات کلیدی
        words = description.lower().split()
        positive_count = sum(1 for word in words if any(
            keyword in word for keyword in self.positive_keywords))
        negative_count = sum(1 for word in words if any(
            keyword in word for keyword in self.negative_keywords))

        # تشخیص نوع پیش‌بینی
        if positive_count > negative_count:
            prediction = "سود"
            confidence = min(positive_count /
                             (positive_count + negative_count) * 100, 95)
        elif negative_count > positive_count:
            prediction = "ضرر"
            confidence = min(negative_count /
                             (positive_count + negative_count) * 100, 95)
        else:
            prediction = "خنثی"
            confidence = 50

        # تولید تحلیل هوشمند
        analysis = self.generate_analysis(
            description, prediction, confidence, analysis_type)

        return {
            'prediction': prediction,
            'confidence': round(confidence, 2),
            'analysis': analysis,
            'positive_keywords_found': positive_count,
            'negative_keywords_found': negative_count,
            'analysis_type': analysis_type
        }

    def generate_analysis(self, description, prediction, confidence, analysis_type):
        """تولید تحلیل متناسب با پیش‌بینی"""

        base_analysis = f"📊 **تحلیل هوش مصنوعی مالی**\n\n"
        base_analysis += f"**نوع تحلیل:** {self.get_analysis_type_name(analysis_type)}\n"
        base_analysis += f"**پیش‌بینی:** {prediction}\n"
        base_analysis += f"**سطح اطمینان:** {confidence}%\n\n"

        if analysis_type == 'technical':
            base_analysis += "📈 **تحلیل تکنیکال:**\n"
            if prediction == "سود":
                base_analysis += "• نشانه‌های فنی مثبت در نمودار مشاهده می‌شود\n"
                base_analysis += "• روند صعودی قوی در حال شکل‌گیری است\n"
                base_analysis += "• حجم معاملات از روند حمایت می‌کند\n"
            else:
                base_analysis += "• مقاومت‌های مهم در نمودار شناسایی شد\n"
                base_analysis += "• سیگنال‌های فنی احتیاط را نشان می‌دهند\n"
                base_analysis += "• نیاز به بررسی دقیق‌تر سطوح حمایت\n"

        elif analysis_type == 'fundamental':
            base_analysis += "🏢 **تحلیل بنیادی:**\n"
            if prediction == "سود":
                base_analysis += "• شاخص‌های بنیادی وضعیت مطلوبی نشان می‌دهند\n"
                base_analysis += "• پتانسیل رشد درآمدی وجود دارد\n"
                base_analysis += "• نسبت‌های مالی در محدوده سالم هستند\n"
            else:
                base_analysis += "• چالش‌هایی در شاخص‌های بنیادی مشاهده می‌شود\n"
                base_analysis += "• نیاز به بهبود در مدیریت هزینه‌ها\n"
                base_analysis += "• بررسی دقیق‌تر جریان نقدی توصیه می‌شود\n"

        elif analysis_type == 'risk':
            base_analysis += "⚡ **تحلیل ریسک:**\n"
            if prediction == "سود":
                base_analysis += "• سطح ریسک در محدوده قابل قبول\n"
                base_analysis += "• تنوع‌بندی مناسب در سرمایه‌گذاری\n"
                base_analysis += "• مدیریت ریسک بهینه اجرا شده است\n"
            else:
                base_analysis += "• سطح ریسک بالاتر از حد معمول\n"
                base_analysis += "• نیاز به بازبینی استراتژی مدیریت ریسک\n"
                base_analysis += "• احتیاط در تصمیم‌گیری ضروری است\n"

        else:  # general
            base_analysis += "📋 **تحلیل عمومی:**\n"
            if prediction == "سود":
                base_analysis += "• شرایط کلی بازار مطلوب به نظر می‌رسد\n"
                base_analysis += "• فرصت‌های مناسبی برای سرمایه‌گذاری وجود دارد\n"
                base_analysis += "• روندهای مثبت در حال تقویت هستند\n"
            else:
                base_analysis += "• شرایط بازار نیازمند احتیاط بیشتر است\n"
                base_analysis += "• نظارت دقیق بر تغییرات بازار ضروری است\n"
                base_analysis += "• امکان تعدیل در استراتژی‌ها وجود دارد\n"

        # اضافه کردن توصیه‌های عملی
        base_analysis += f"\n💡 **توصیه‌های عملی:**\n"

        if prediction == "سود":
            if confidence > 80:
                base_analysis += "• با اطمینان بالا می‌توانید اقدام کنید\n"
                base_analysis += "• تنوع‌بندی را در استراتژی خود حفظ کنید\n"
                base_analysis += "• نقاط خروج مناسب را از قبل تعیین کنید\n"
            else:
                base_analysis += "• با احتیاط و به تدریج اقدام کنید\n"
                base_analysis += "• حد ضرر تعیین کنید\n"
                base_analysis += "• اخبار و تحولات بازار را پیگیری کنید\n"

        elif prediction == "ضرر":
            if confidence > 80:
                base_analysis += "• از تصمیم‌گیری‌های عجولانه پرهیز کنید\n"
                base_analysis += "• گزینه‌های جایگزین را بررسی کنید\n"
                base_analysis += "• مشورت با متخصصان مالی توصیه می‌شود\n"
            else:
                base_analysis += "• نظارت دقیق بر وضعیت داشته باشید\n"
                base_analysis += "• برنامه‌ریزی احتیاطی انجام دهید\n"
                base_analysis += "• آماده واکنش به تغییرات بازار باشید\n"

        else:
            base_analysis += "• اطلاعات بیشتری جمع‌آوری کنید\n"
            base_analysis += "• تحلیل‌های تکمیلی انجام دهید\n"
            base_analysis += "• تصمیم‌گیری را به زمان مناسب موکول کنید\n"

        base_analysis += f"\n📝 **خلاصه توصیف:** {description[:150]}..."

        return base_analysis

    def get_analysis_type_name(self, analysis_type):
        """دریافت نام فارسی نوع تحلیل"""
        type_names = {
            'general': 'عمومی',
            'technical': 'تکنیکال',
            'fundamental': 'بنیادی',
            'risk': 'ریسک'
        }
        return type_names.get(analysis_type, 'عمومی')

# ==================== CALCULATOR MODULE ====================


class SmartCalculator:
    def __init__(self):
        self.history = []

    def calculate(self, expression):
        """محاسبه عبارت ریاضی با پشتیبانی از عملیات پیشرفته"""
        try:
            # پاکسازی عبارت
            expression = expression.replace(
                '×', '*').replace('÷', '/').replace(' ', '')

            # بررسی ایمنی عبارت
            if not self.is_safe_expression(expression):
                return "خطا: عبارت نامعتبر است"

            # محاسبه نتیجه
            result = eval(expression)

            # ذخیره در تاریخچه
            calculation_data = {
                'expression': expression,
                'result': result,
                'calculation_type': 'basic',
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }
            self.history.append(calculation_data)

            # ذخیره در پایگاه داده
            db = get_db()
            db.execute(
                'INSERT INTO calculator_history (expression, result, calculation_type) VALUES (?, ?, ?)',
                (expression, str(result), 'basic')
            )
            db.commit()

            return str(result)

        except ZeroDivisionError:
            return "خطا: تقسیم بر صفر"
        except Exception as e:
            return f"خطا: عبارت نامعتبر است"

    def is_safe_expression(self, expression):
        """بررسی ایمنی عبارت ریاضی"""
        # فقط کاراکترهای مجاز
        allowed_chars = set('0123456789+-*/.() ')
        if not all(c in allowed_chars for c in expression):
            return False

        # جلوگیری از دسترسی به ماژول‌های خطرناک
        dangerous_keywords = ['import', 'exec',
                              'eval', 'open', 'file', 'os', 'sys', '__']
        if any(keyword in expression.lower() for keyword in dangerous_keywords):
            return False

        return True

    def financial_calculation(self, calculation_type, *args):
        """محاسبات مالی تخصصی"""
        try:
            if calculation_type == "profit_margin":
                revenue, cost = args
                if revenue == 0:
                    return "خطا: درآمد نمی‌تواند صفر باشد"
                margin = ((revenue - cost) / revenue) * 100
                result_text = f"حاشیه سود: {margin:.2f}%"
                calculation_data = {
                    'expression': f'حاشیه سود (درآمد: {revenue:,}, هزینه: {cost:,})',
                    'result': result_text,
                    'calculation_type': 'profit_margin',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                }
                self.history.append(calculation_data)

                # ذخیره در پایگاه داده
                db = get_db()
                db.execute(
                    'INSERT INTO calculator_history (expression, result, calculation_type) VALUES (?, ?, ?)',
                    (f'حاشیه سود (درآمد: {revenue}, هزینه: {cost})',
                     result_text, 'financial')
                )
                db.commit()

                return result_text

            elif calculation_type == "roi":
                investment, gain = args
                if investment == 0:
                    return "خطا: سرمایه‌گذاری نمی‌تواند صفر باشد"
                roi = ((gain - investment) / investment) * 100
                result_text = f"بازده سرمایه: {roi:.2f}%"
                calculation_data = {
                    'expression': f'ROI (سرمایه: {investment:,}, سود: {gain:,})',
                    'result': result_text,
                    'calculation_type': 'roi',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                }
                self.history.append(calculation_data)

                db = get_db()
                db.execute(
                    'INSERT INTO calculator_history (expression, result, calculation_type) VALUES (?, ?, ?)',
                    (f'ROI (سرمایه: {investment}, سود: {gain})',
                     result_text, 'financial')
                )
                db.commit()

                return result_text

            elif calculation_type == "compound_interest":
                principal, rate, time = args
                amount = principal * (1 + rate/100) ** time
                result_text = f"مبلغ نهایی: {amount:,.0f} ریال"
                calculation_data = {
                    'expression': f'سود مرکب (سرمایه: {principal:,}, نرخ: {rate}%, زمان: {time} سال)',
                    'result': result_text,
                    'calculation_type': 'compound_interest',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                }
                self.history.append(calculation_data)

                db = get_db()
                db.execute(
                    'INSERT INTO calculator_history (expression, result, calculation_type) VALUES (?, ?, ?)',
                    (f'سود مرکب (سرمایه: {principal}, نرخ: {rate}%, زمان: {time} سال)',
                     result_text, 'financial')
                )
                db.commit()

                return result_text

            elif calculation_type == "loan_payment":
                principal, rate, months = args
                if rate == 0:
                    monthly_payment = principal / months
                else:
                    monthly_rate = rate / 100 / 12
                    monthly_payment = principal * monthly_rate * \
                        (1 + monthly_rate) ** months / \
                        ((1 + monthly_rate) ** months - 1)
                result_text = f"قسط ماهانه: {monthly_payment:,.0f} ریال"
                calculation_data = {
                    'expression': f'قسط وام (مبلغ: {principal:,}, نرخ: {rate}%, اقساط: {months})',
                    'result': result_text,
                    'calculation_type': 'loan_payment',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                }
                self.history.append(calculation_data)

                db = get_db()
                db.execute(
                    'INSERT INTO calculator_history (expression, result, calculation_type) VALUES (?, ?, ?)',
                    (f'قسط وام (مبلغ: {principal}, نرخ: {rate}%, اقساط: {months})',
                     result_text, 'financial')
                )
                db.commit()

                return result_text

            else:
                return "نوع محاسبه پشتیبانی نمی‌شود"

        except Exception as e:
            return f"خطا در محاسبه مالی: {str(e)}"

    def get_history(self):
        """دریافت تاریخچه محاسبات"""
        return self.history

    def clear_history(self):
        """پاک کردن تاریخچه"""
        self.history = []


# ایجاد نمونه‌های ماژول‌ها
ai_analyzer = FinancialAIAnalyzer()
calculator = SmartCalculator()

# ==================== COMBINED ADVANCED UI ====================
COMBINED_ADVANCED_HTML = '''
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>سیستم حسابداری پیشرفته یکپارچه</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --primary: #4361ee;
            --secondary: #3f37c9;
            --success: #4cc9f0;
            --danger: #f72585;
            --warning: #f8961e;
            --dark: #1a1a2e;
            --light: #f8f9fa;
            --sidebar-width: 280px;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }

        body {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            color: #333;
        }

        .app-container {
            display: flex;
            min-height: 100vh;
        }

        /* نوار کناری */
        .sidebar {
            width: var(--sidebar-width);
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(20px);
            border-left: 1px solid rgba(255, 255, 255, 0.2);
            padding: 30px 0;
            box-shadow: 5px 0 30px rgba(0,0,0,0.1);
        }

        .logo {
            text-align: center;
            padding: 0 25px 30px;
            border-bottom: 2px solid #f8f9fa;
            margin-bottom: 25px;
        }

        .logo h1 {
            color: var(--primary);
            font-size: 1.8em;
            margin-bottom: 5px;
        }

        .logo p {
            color: #666;
            font-size: 0.9em;
        }

        .nav-links {
            list-style: none;
            padding: 0 20px;
        }

        .nav-links li {
            margin-bottom: 8px;
        }

        .nav-links a {
            display: flex;
            align-items: center;
            padding: 15px 20px;
            color: #555;
            text-decoration: none;
            border-radius: 12px;
            transition: all 0.3s ease;
            font-weight: 500;
        }

        .nav-links a:hover, .nav-links a.active {
            background: var(--primary);
            color: white;
            transform: translateX(-5px);
        }

        .nav-links i {
            margin-left: 12px;
            font-size: 1.2em;
        }

        /* محتوای اصلی */
        .main-content {
            flex: 1;
            padding: 30px;
            overflow-y: auto;
        }

        .header {
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(20px);
            border-radius: 20px;
            padding: 25px;
            margin-bottom: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(20px);
            border-radius: 15px;
            padding: 25px;
            box-shadow: 0 8px 25px rgba(0,0,0,0.1);
            border: 1px solid rgba(255,255,255,0.2);
            transition: transform 0.3s ease;
            position: relative;
        }

        .stat-card:hover {
            transform: translateY(-5px);
        }

        .stat-card.income { border-top: 4px solid var(--success); }
        .stat-card.expense { border-top: 4px solid var(--danger); }
        .stat-card.balance { border-top: 4px solid var(--primary); }
        .stat-card.profit { border-top: 4px solid var(--warning); }
        .stat-card.target { border-top: 4px solid #9b59b6; }

        .stat-icon {
            width: 50px;
            height: 50px;
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.5em;
            margin-bottom: 15px;
        }

        .income .stat-icon { background: rgba(76, 201, 240, 0.1); color: var(--success); }
        .expense .stat-icon { background: rgba(247, 37, 133, 0.1); color: var(--danger); }
        .balance .stat-icon { background: rgba(67, 97, 238, 0.1); color: var(--primary); }
        .profit .stat-icon { background: rgba(248, 150, 30, 0.1); color: var(--warning); }
        .target .stat-icon { background: rgba(155, 89, 182, 0.1); color: #9b59b6; }

        .stat-value {
            font-size: 1.8em;
            font-weight: bold;
            margin: 10px 0;
        }

        .stat-title {
            color: #666;
            font-size: 0.9em;
        }

        .balance-edit-btn {
            position: absolute;
            top: 15px;
            left: 15px;
            background: rgba(255,255,255,0.8);
            border: none;
            border-radius: 8px;
            width: 30px;
            height: 30px;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            color: #666;
            transition: all 0.3s ease;
        }

        .balance-edit-btn:hover {
            background: var(--primary);
            color: white;
        }

        /* کارت‌ها */
        .card {
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(20px);
            border-radius: 20px;
            padding: 30px;
            margin-bottom: 25px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
            border: 1px solid rgba(255,255,255,0.2);
        }

        .card-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 25px;
        }

        .card-title {
            font-size: 1.4em;
            font-weight: 600;
            color: var(--dark);
        }

        /* فرم‌ها */
        .form-group {
            margin-bottom: 20px;
        }

        .form-label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: var(--dark);
        }

        .form-control {
            width: 100%;
            padding: 15px 20px;
            border: 2px solid #e9ecef;
            border-radius: 12px;
            font-size: 16px;
            transition: all 0.3s ease;
            background: white;
        }

        .form-control:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(67, 97, 238, 0.1);
            outline: none;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 15px 30px;
            border: none;
            border-radius: 12px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            text-decoration: none;
        }

        .btn-primary {
            background: var(--primary);
            color: white;
        }

        .btn-primary:hover {
            background: var(--secondary);
            transform: translateY(-2px);
            box-shadow: 0 10px 25px rgba(67, 97, 238, 0.3);
        }

        .btn-sm {
            padding: 8px 16px;
            font-size: 14px;
        }

        /* جدول‌ها */
        .table-container {
            background: white;
            border-radius: 15px;
            overflow: hidden;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }

        .table {
            width: 100%;
            border-collapse: collapse;
        }

        .table th {
            background: #f8f9fa;
            padding: 18px 20px;
            text-align: right;
            font-weight: 600;
            color: var(--dark);
            border-bottom: 2px solid #e9ecef;
        }

        .table td {
            padding: 16px 20px;
            border-bottom: 1px solid #e9ecef;
        }

        .table tr:hover td {
            background: #f8f9ff;
        }

        .income-badge {
            background: #d4edda;
            color: #155724;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
        }

        .expense-badge {
            background: #f8d7da;
            color: #721c24;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
        }

        .transfer-badge {
            background: #cce7ff;
            color: #004085;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
        }

        /* نمودار */
        .chart-container {
            background: white;
            border-radius: 15px;
            padding: 25px;
            margin: 20px 0;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }

        .config-section {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 25px;
            border: 1px solid #e9ecef;
        }

        .section-title {
            color: var(--dark);
            margin-bottom: 20px;
            padding-bottom: 15px;
            border-bottom: 2px solid var(--primary);
            font-size: 1.3em;
        }

        /* مودال */
        .modal {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0,0,0,0.5);
            z-index: 1000;
            align-items: center;
            justify-content: center;
        }

        .modal-content {
            background: white;
            border-radius: 20px;
            padding: 30px;
            width: 90%;
            max-width: 500px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
        }

        .modal-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }

        .modal-title {
            font-size: 1.4em;
            font-weight: 600;
            color: var(--dark);
        }

        .close-modal {
            background: none;
            border: none;
            font-size: 1.5em;
            cursor: pointer;
            color: #666;
        }

        /* پاسخگویی */
        @media (max-width: 768px) {
            .app-container {
                flex-direction: column;
            }
            
            .sidebar {
                width: 100%;
                border-left: none;
                border-bottom: 1px solid rgba(255,255,255,0.2);
            }
            
            .stats-grid {
                grid-template-columns: 1fr;
            }
            
            .card-header {
                flex-direction: column;
                gap: 15px;
                align-items: flex-start;
            }
        }

        /* استایل‌های ساده برای تراکنش سریع */
        .quick-transaction-section {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 25px;
            border: 1px solid #e9ecef;
        }
        
        .edit-btn {
            background: #f39c12;
            color: white;
        }
        
        .delete-btn {
            background: #e74c3c;
            color: white;
        }
        
        .action-buttons {
            display: flex;
            gap: 5px;
        }
        
        /* ماشین حساب */
        .calculator-container {
            background: white;
            border-radius: 15px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }
        
        .calculator-display {
            background: #f8f9fa;
            border: 2px solid #e9ecef;
            border-radius: 10px;
            padding: 20px;
            font-size: 1.5em;
            text-align: left;
            margin-bottom: 15px;
            min-height: 60px;
            direction: ltr;
            font-family: 'Courier New', monospace;
        }
        
        .calculator-buttons {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 10px;
        }
        
        .calc-btn {
            padding: 15px;
            border: none;
            border-radius: 10px;
            font-size: 1.2em;
            background: #e9ecef;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        
        .calc-btn:hover {
            background: #dee2e6;
        }
        
        .calc-btn.operator {
            background: var(--primary);
            color: white;
        }
        
        .calc-btn.operator:hover {
            background: var(--secondary);
        }
        
        .calc-btn.equals {
            background: var(--success);
            color: white;
            grid-column: span 2;
        }
        
        .calc-btn.equals:hover {
            background: #3a0ca3;
        }
        
        .calc-btn.clear {
            background: var(--danger);
            color: white;
        }
        
        .calc-btn.clear:hover {
            background: #d90429;
        }
        
        /* تحلیل هوش مصنوعی */
        .ai-analysis-container {
            background: white;
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 20px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }
        
        .ai-result {
            background: #f8f9fa;
            border-radius: 10px;
            padding: 20px;
            margin-top: 15px;
            border-right: 4px solid var(--primary);
        }
        
        .prediction-profit {
            border-right-color: var(--success);
        }
        
        .prediction-loss {
            border-right-color: var(--danger);
        }
        
        .prediction-neutral {
            border-right-color: var(--warning);
        }
        
        .confidence-bar {
            height: 10px;
            background: #e9ecef;
            border-radius: 5px;
            margin: 10px 0;
            overflow: hidden;
        }
        
        .confidence-fill {
            height: 100%;
            border-radius: 5px;
            transition: width 0.5s ease;
        }
        
        .confidence-profit {
            background: var(--success);
        }
        
        .confidence-loss {
            background: var(--danger);
        }
        
        .confidence-neutral {
            background: var(--warning);
        }
        
        .financial-calculator {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 12px;
            margin-bottom: 20px;
        }
        
        .financial-form {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
            margin-bottom: 15px;
        }
        
        .history-item {
            padding: 10px;
            border-bottom: 1px solid #e9ecef;
            display: flex;
            justify-content: space-between;
        }
        
        .history-item:last-child {
            border-bottom: none;
        }
        
        .analysis-history-item {
            background: white;
            border-radius: 10px;
            padding: 15px;
            margin-bottom: 10px;
            border-right: 4px solid var(--primary);
            cursor: pointer;
            transition: all 0.3s ease;
        }
        
        .analysis-history-item:hover {
            transform: translateX(-5px);
        }
        
        .financial-result {
            background: #e8f5e8;
            border: 1px solid #4caf50;
            border-radius: 8px;
            padding: 15px;
            margin-top: 10px;
            direction: rtl;
        }
        
        .loading-spinner {
            display: none;
            text-align: center;
            padding: 20px;
        }
        
        .spinner {
            border: 4px solid #f3f3f3;
            border-top: 4px solid var(--primary);
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 2s linear infinite;
            margin: 0 auto;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    </style>
</head>
<body>
    <div class="app-container">
        <!-- نوار کناری -->
        <nav class="sidebar">
            <div class="logo">
                <h1><i class="fas fa-calculator"></i> سیستم حسابداری</h1>
                <p>ساده • قابل تنظیم • حرفه‌ای</p>
            </div>
            
            <ul class="nav-links">
                <li><a href="#" class="active" onclick="showSection('dashboard')">
                    <i class="fas fa-chart-line"></i>
                    داشبورد
                </a></li>
                <li><a href="#" onclick="showSection('calculator')">
                    <i class="fas fa-calculator"></i>
                    ماشین حساب
                </a></li>
                <li><a href="#" onclick="showSection('aiAnalysis')">
                    <i class="fas fa-robot"></i>
                    تحلیل هوش مصنوعی
                </a></li>
                <li><a href="#" onclick="showSection('transactions')">
                    <i class="fas fa-exchange-alt"></i>
                    تراکنش‌ها
                </a></li>
                <li><a href="#" onclick="showSection('accounts')">
                    <i class="fas fa-wallet"></i>
                    حساب‌ها
                </a></li>
                <li><a href="#" onclick="showSection('categories')">
                    <i class="fas fa-tags"></i>
                    دسته‌بندی‌ها
                </a></li>
                <li><a href="#" onclick="showSection('reports')">
                    <i class="fas fa-chart-bar"></i>
                    گزارشات
                </a></li>
                <li><a href="#" onclick="showSection('analysis')">
                    <i class="fas fa-chart-pie"></i>
                    تحلیل مالی
                </a></li>
                <li><a href="#" onclick="showSection('settings')">
                    <i class="fas fa-cog"></i>
                    تنظیمات
                </a></li>
            </ul>
        </nav>

        <!-- محتوای اصلی -->
        <main class="main-content">
            <!-- هدر -->
            <div class="header">
                <h1 id="pageTitle">داشبورد مالی</h1>
                <p id="pageSubtitle">نمای کلی وضعیت مالی شما</p>
            </div>

            <!-- آمار سریع -->
            <div class="stats-grid" id="statsGrid">
                <!-- آمار در اینجا توسط جاوااسکریپت پر می‌شود -->
            </div>

            <!-- بخش‌های مختلف -->
            <div id="dashboardSection">
                <!-- تراکنش سریع -->
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">تراکنش سریع</h2>
                    </div>
                    <div class="quick-transaction-section">
                        <div class="form-group">
                            <label class="form-label">نوع تراکنش:</label>
                            <select class="form-control" id="quickType">
                                <option value="income">درآمد</option>
                                <option value="expense">هزینه</option>
                                <option value="transfer">انتقال</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label class="form-label">مبلغ (ریال):</label>
                            <input type="number" class="form-control" id="quickAmount" placeholder="مبلغ را وارد کنید">
                        </div>
                        <div class="form-group">
                            <label class="form-label">شرح:</label>
                            <input type="text" class="form-control" id="quickDescription" placeholder="شرح تراکنش">
                        </div>
                        <button type="button" class="btn btn-primary" onclick="addQuickTransaction()">
                            <i class="fas fa-check"></i>
                            ثبت تراکنش
                        </button>
                    </div>
                </div>

                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">تراکنش‌های اخیر</h2>
                        <button class="btn btn-primary" onclick="showSection('transactions')">
                            <i class="fas fa-plus"></i>
                            تراکنش جدید
                        </button>
                    </div>
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>تاریخ</th>
                                    <th>شرح</th>
                                    <th>مبلغ</th>
                                    <th>نوع</th>
                                    <th>حساب مبدا</th>
                                    <th>حساب مقصد</th>
                                    <th>عملیات</th>
                                </tr>
                            </thead>
                            <tbody id="recentTransactions">
                                <!-- تراکنش‌ها اینجا نمایش داده می‌شوند -->
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="chart-container">
                    <canvas id="financialChart" width="400" height="200"></canvas>
                </div>
            </div>

            <!-- بخش ماشین حساب -->
            <div id="calculatorSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">ماشین حساب مالی هوشمند</h2>
                    </div>
                    
                    <div class="calculator-container">
                        <div class="calculator-display" id="calcDisplay">0</div>
                        <div class="calculator-buttons">
                            <button class="calc-btn clear" onclick="clearCalculator()">C</button>
                            <button class="calc-btn" onclick="appendToDisplay('(')">(</button>
                            <button class="calc-btn" onclick="appendToDisplay(')')">)</button>
                            <button class="calc-btn operator" onclick="appendToDisplay('/')">÷</button>
                            
                            <button class="calc-btn" onclick="appendToDisplay('7')">7</button>
                            <button class="calc-btn" onclick="appendToDisplay('8')">8</button>
                            <button class="calc-btn" onclick="appendToDisplay('9')">9</button>
                            <button class="calc-btn operator" onclick="appendToDisplay('*')">×</button>
                            
                            <button class="calc-btn" onclick="appendToDisplay('4')">4</button>
                            <button class="calc-btn" onclick="appendToDisplay('5')">5</button>
                            <button class="calc-btn" onclick="appendToDisplay('6')">6</button>
                            <button class="calc-btn operator" onclick="appendToDisplay('-')">-</button>
                            
                            <button class="calc-btn" onclick="appendToDisplay('1')">1</button>
                            <button class="calc-btn" onclick="appendToDisplay('2')">2</button>
                            <button class="calc-btn" onclick="appendToDisplay('3')">3</button>
                            <button class="calc-btn operator" onclick="appendToDisplay('+')">+</button>
                            
                            <button class="calc-btn" onclick="appendToDisplay('0')">0</button>
                            <button class="calc-btn" onclick="appendToDisplay('.')">.</button>
                            <button class="calc-btn equals" onclick="calculateResult()">=</button>
                        </div>
                    </div>
                    
                    <div class="financial-calculator">
                        <h3 class="section-title">محاسبات مالی تخصصی</h3>
                        <div class="financial-form">
                            <div class="form-group">
                                <label class="form-label">حاشیه سود</label>
                                <input type="number" class="form-control" id="revenue" placeholder="درآمد (ریال)">
                                <input type="number" class="form-control" id="cost" placeholder="هزینه (ریال)" style="margin-top: 5px;">
                                <button class="btn btn-primary btn-sm" onclick="calculateProfitMargin()" style="margin-top: 5px; width: 100%;">
                                    <i class="fas fa-percentage"></i>
                                    محاسبه حاشیه سود
                                </button>
                            </div>
                            <div class="form-group">
                                <label class="form-label">بازده سرمایه (ROI)</label>
                                <input type="number" class="form-control" id="investment" placeholder="سرمایه‌گذاری (ریال)">
                                <input type="number" class="form-control" id="gain" placeholder="سود (ریال)" style="margin-top: 5px;">
                                <button class="btn btn-primary btn-sm" onclick="calculateROI()" style="margin-top: 5px; width: 100%;">
                                    <i class="fas fa-chart-line"></i>
                                    محاسبه ROI
                                </button>
                            </div>
                        </div>
                        <div class="financial-form">
                            <div class="form-group">
                                <label class="form-label">سود مرکب</label>
                                <input type="number" class="form-control" id="principal" placeholder="سرمایه اولیه (ریال)">
                                <input type="number" class="form-control" id="rate" placeholder="نرخ سود (%)" style="margin-top: 5px;">
                                <input type="number" class="form-control" id="time" placeholder="مدت (سال)" style="margin-top: 5px;">
                                <button class="btn btn-primary btn-sm" onclick="calculateCompoundInterest()" style="margin-top: 5px; width: 100%;">
                                    <i class="fas fa-chart-bar"></i>
                                    محاسبه سود مرکب
                                </button>
                            </div>
                            <div class="form-group">
                                <label class="form-label">قسط وام</label>
                                <input type="number" class="form-control" id="loanAmount" placeholder="مبلغ وام (ریال)">
                                <input type="number" class="form-control" id="loanRate" placeholder="نرخ سود (%)" style="margin-top: 5px;">
                                <input type="number" class="form-control" id="loanMonths" placeholder="تعداد اقساط" style="margin-top: 5px;">
                                <button class="btn btn-primary btn-sm" onclick="calculateLoanPayment()" style="margin-top: 5px; width: 100%;">
                                    <i class="fas fa-hand-holding-usd"></i>
                                    محاسبه قسط
                                </button>
                            </div>
                        </div>
                    </div>
                    
                    <div class="calculator-container">
                        <div class="card-header">
                            <h3 class="section-title">تاریخچه محاسبات</h3>
                            <button class="btn btn-sm btn-primary" onclick="clearCalculationHistory()">
                                <i class="fas fa-trash"></i>
                                پاک کردن تاریخچه
                            </button>
                        </div>
                        <div id="calculationHistory">
                            <!-- تاریخچه محاسبات اینجا نمایش داده می‌شود -->
                        </div>
                    </div>
                </div>
            </div>

            <!-- بخش تحلیل هوش مصنوعی -->
            <div id="aiAnalysisSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">تحلیل هوش مصنوعی نمودارهای مالی</h2>
                    </div>
                    
                    <div class="ai-analysis-container">
                        <div class="form-group">
                            <label class="form-label">توصیف نمودار یا وضعیت مالی:</label>
                            <textarea class="form-control" id="chartDescription" rows="5" placeholder="نمودار یا وضعیت مالی خود را به طور کامل توصیف کنید. مثال: 'نمودار نشان می‌دهد که سهام شرکت در سه ماه گذشته رشد ۲۰ درصدی داشته و حجم معاملات افزایش یافته است...'"></textarea>
                        </div>
                        
                        <div class="form-group">
                            <label class="form-label">نوع تحلیل:</label>
                            <select class="form-control" id="analysisType">
                                <option value="general">تحلیل عمومی</option>
                                <option value="technical">تحلیل تکنیکال</option>
                                <option value="fundamental">تحلیل بنیادی</option>
                                <option value="risk">تحلیل ریسک</option>
                            </select>
                        </div>
                        
                        <button type="button" class="btn btn-primary" onclick="analyzeWithAI()">
                            <i class="fas fa-robot"></i>
                            تحلیل با هوش مصنوعی
                        </button>
                        
                        <div class="loading-spinner" id="aiLoading">
                            <div class="spinner"></div>
                            <p>در حال تحلیل... لطفا منتظر بمانید</p>
                        </div>
                        
                        <div id="aiAnalysisResult" style="display: none;">
                            <!-- نتیجه تحلیل هوش مصنوعی اینجا نمایش داده می‌شود -->
                        </div>
                    </div>
                    
                    <div class="ai-analysis-container">
                        <h3 class="section-title">تحلیل‌های قبلی</h3>
                        <div id="previousAnalyses">
                            <!-- تحلیل‌های قبلی اینجا نمایش داده می‌شوند -->
                        </div>
                    </div>
                </div>
            </div>

            <!-- بخش تراکنش‌ها -->
            <div id="transactionsSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">مدیریت تراکنش‌ها</h2>
                    </div>
                    
                    <div class="config-section">
                        <h3 class="section-title">ثبت تراکنش جدید</h3>
                        <div class="form-group">
                            <label class="form-label">نوع تراکنش:</label>
                            <select class="form-control" id="transactionType" onchange="toggleTransactionFields()">
                                <option value="income">درآمد</option>
                                <option value="expense">هزینه</option>
                                <option value="transfer">انتقال</option>
                            </select>
                        </div>
                        
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px;" id="accountFields">
                            <div class="form-group" id="fromAccountGroup">
                                <label class="form-label">از حساب:</label>
                                <select class="form-control" id="fromAccount">
                                    <!-- حساب‌ها در اینجا پر می‌شوند -->
                                </select>
                            </div>
                            <div class="form-group" id="toAccountGroup">
                                <label class="form-label">به حساب:</label>
                                <select class="form-control" id="toAccount">
                                    <!-- حساب‌ها در اینجا پر می‌شوند -->
                                </select>
                            </div>
                        </div>

                        <div class="form-group">
                            <label class="form-label">مبلغ (ریال):</label>
                            <input type="number" class="form-control" id="transactionAmount" placeholder="مبلغ را وارد کنید">
                        </div>

                        <div class="form-group">
                            <label class="form-label">دسته‌بندی:</label>
                            <select class="form-control" id="transactionCategory">
                                <!-- دسته‌بندی‌ها در اینجا پر می‌شوند -->
                            </select>
                        </div>

                        <div class="form-group">
                            <label class="form-label">شرح تراکنش:</label>
                            <textarea class="form-control" id="transactionDescription" rows="3" placeholder="شرح کامل تراکنش"></textarea>
                        </div>

                        <button type="button" class="btn btn-primary" onclick="saveTransaction()">
                            <i class="fas fa-check"></i>
                            ثبت تراکنش
                        </button>
                    </div>
                </div>

                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">تاریخچه تراکنش‌ها</h2>
                    </div>
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>تاریخ</th>
                                    <th>نوع</th>
                                    <th>شرح</th>
                                    <th>مبلغ</th>
                                    <th>حساب مبدا</th>
                                    <th>حساب مقصد</th>
                                    <th>دسته‌بندی</th>
                                    <th>عملیات</th>
                                </tr>
                            </thead>
                            <tbody id="allTransactions">
                                <!-- تمام تراکنش‌ها اینجا نمایش داده می‌شوند -->
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- بخش حساب‌ها -->
            <div id="accountsSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">مدیریت حساب‌ها</h2>
                    </div>
                    
                    <div class="config-section">
                        <h3 class="section-title">افزودن حساب جدید</h3>
                        <div class="form-group">
                            <label class="form-label">نام حساب:</label>
                            <input type="text" class="form-control" id="accountName" placeholder="نام حساب جدید">
                        </div>
                        <div class="form-group">
                            <label class="form-label">موجودی اولیه (ریال):</label>
                            <input type="number" class="form-control" id="accountBalance" placeholder="موجودی اولیه">
                        </div>
                        <div class="form-group">
                            <label class="form-label">رنگ نمایش:</label>
                            <input type="color" class="form-control" id="accountColor" value="#3498db">
                        </div>
                        <button type="button" class="btn btn-primary" onclick="addAccount()">
                            <i class="fas fa-plus"></i>
                            افزودن حساب
                        </button>
                    </div>
                    
                    <h3 class="section-title">حساب‌های موجود</h3>
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>نام حساب</th>
                                    <th>نوع</th>
                                    <th>موجودی</th>
                                    <th>رنگ</th>
                                    <th>عملیات</th>
                                </tr>
                            </thead>
                            <tbody id="accountsTable">
                                <!-- حساب‌ها اینجا نمایش داده می‌شوند -->
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- بخش دسته‌بندی‌ها -->
            <div id="categoriesSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">مدیریت دسته‌بندی‌ها</h2>
                    </div>
                    
                    <div class="config-section">
                        <h3 class="section-title">افزودن دسته‌بندی جدید</h3>
                        <div class="form-group">
                            <label class="form-label">نام دسته‌بندی:</label>
                            <input type="text" class="form-control" id="categoryName" placeholder="نام دسته‌بندی جدید">
                        </div>
                        <div class="form-group">
                            <label class="form-label">نوع:</label>
                            <select class="form-control" id="categoryType">
                                <option value="income">درآمد</option>
                                <option value="expense">هزینه</option>
                                <option value="both">هر دو</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label class="form-label">رنگ نمایش:</label>
                            <input type="color" class="form-control" id="categoryColor" value="#666666">
                        </div>
                        <div class="form-group">
                            <label class="form-label">آیکون:</label>
                            <select class="form-control" id="categoryIcon">
                                <option value="💰">💰 پول</option>
                                <option value="🛠️">🛠️ خدمات</option>
                                <option value="👨‍💼">👨‍💼 حقوق</option>
                                <option value="🏢">🏢 اجاره</option>
                                <option value="📦">📦 مواد</option>
                                <option value="📊">📊 متفرقه</option>
                                <option value="📢">📢 تبلیغات</option>
                                <option value="🚚">🚚 حمل و نقل</option>
                            </select>
                        </div>
                        <button type="button" class="btn btn-primary" onclick="addCategory()">
                            <i class="fas fa-plus"></i>
                            افزودن دسته‌بندی
                        </button>
                    </div>
                    
                    <h3 class="section-title">دسته‌بندی‌های موجود</h3>
                    <div class="table-container">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>نام</th>
                                    <th>نوع</th>
                                    <th>رنگ</th>
                                    <th>آیکون</th>
                                    <th>عملیات</th>
                                </tr>
                            </thead>
                            <tbody id="categoriesTable">
                                <!-- دسته‌بندی‌ها اینجا نمایش داده می‌شوند -->
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- بخش گزارشات -->
            <div id="reportsSection" style="display: none;">
                <div class="card">
                    <h2 class="card-title">گزارشات مالی</h2>
                    <div class="chart-container">
                        <canvas id="incomeExpenseChart" width="400" height="200"></canvas>
                    </div>
                </div>
                
                <div class="card">
                    <h2 class="card-title">گزارش گردش حساب‌ها</h2>
                    <div id="accountFlowReport">
                        <!-- گزارش گردش حساب‌ها در اینجا نمایش داده می‌شود -->
                    </div>
                </div>
            </div>

            <!-- بخش تحلیل -->
            <div id="analysisSection" style="display: none;">
                <div class="card">
                    <h2 class="card-title">تحلیل مالی هوشمند</h2>
                    <div id="financialAnalysis">
                        <!-- تحلیل‌ها اینجا نمایش داده می‌شوند -->
                    </div>
                </div>
            </div>

            <!-- بخش تنظیمات -->
            <div id="settingsSection" style="display: none;">
                <div class="card">
                    <div class="card-header">
                        <h2 class="card-title">تنظیمات سیستم</h2>
                    </div>
                    
                    <div class="config-section">
                        <h3 class="section-title">تنظیمات موجودی</h3>
                        <div class="form-group">
                            <label class="form-label">موجودی کل هدف (ریال):</label>
                            <input type="number" class="form-control" id="targetBalance" placeholder="موجودی هدف را وارد کنید">
                        </div>
                        <button type="button" class="btn btn-primary" onclick="saveTargetBalance()">
                            <i class="fas fa-save"></i>
                            ذخیره موجودی هدف
                        </button>
                    </div>

                    <div class="config-section">
                        <h3 class="section-title">تنظیمات پیشرفته</h3>
                        <div class="form-group">
                            <label class="form-label">روش محاسبه موجودی:</label>
                            <select class="form-control" id="balanceCalculationMethod">
                                <option value="auto">محاسبه خودکار از حساب‌ها</option>
                                <option value="manual">استفاده از موجودی دستی</option>
                            </select>
                        </div>
                        <button type="button" class="btn btn-primary" onclick="saveBalanceSettings()">
                            <i class="fas fa-save"></i>
                            ذخیره تنظیمات
                        </button>
                    </div>
                    
                    <div class="config-section">
                        <h3 class="section-title">ویرایش دستی آمار مالی</h3>
                        <div class="form-group">
                            <label class="form-label">درآمد کل (ریال):</label>
                            <input type="number" class="form-control" id="manualIncome" placeholder="درآمد کل را وارد کنید">
                        </div>
                        <div class="form-group">
                            <label class="form-label">هزینه کل (ریال):</label>
                            <input type="number" class="form-control" id="manualExpense" placeholder="هزینه کل را وارد کنید">
                        </div>
                        <div class="form-group">
                            <label class="form-label">سود خالص (ریال):</label>
                            <input type="number" class="form-control" id="manualProfit" placeholder="سود خالص را وارد کنید">
                        </div>
                        <button type="button" class="btn btn-primary" onclick="saveManualStats()">
                            <i class="fas fa-save"></i>
                            ذخیره آمار دستی
                        </button>
                    </div>
                </div>
            </div>
        </main>
    </div>

    <!-- مودال ویرایش موجودی -->
    <div class="modal" id="balanceModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3 class="modal-title">ویرایش موجودی کل</h3>
                <button class="close-modal" onclick="closeBalanceModal()">&times;</button>
            </div>
            <div class="form-group">
                <label class="form-label">موجودی کل جدید (ریال):</label>
                <input type="number" class="form-control" id="newTotalBalance" placeholder="موجودی کل را وارد کنید">
            </div>
            <div class="form-group">
                <label class="form-label">نحوه اعمال تغییرات:</label>
                <select class="form-control" id="balanceUpdateMethod">
                    <option value="adjust">تغییر خودکار حساب‌ها</option>
                    <option value="set">تنظیم مستقیم</option>
                </select>
            </div>
            <div style="display: flex; gap: 10px; margin-top: 20px;">
                <button type="button" class="btn btn-primary" onclick="updateTotalBalance()">
                    <i class="fas fa-check"></i>
                    اعمال تغییرات
                </button>
                <button type="button" class="btn" style="background: #95a5a6; color: white;" onclick="closeBalanceModal()">
                    <i class="fas fa-times"></i>
                    انصراف
                </button>
            </div>
        </div>
    </div>

    <!-- مودال ویرایش حساب -->
    <div class="modal" id="accountModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3 class="modal-title">ویرایش حساب</h3>
                <button class="close-modal" onclick="closeAccountModal()">&times;</button>
            </div>
            <div class="form-group">
                <label class="form-label">نام حساب:</label>
                <input type="text" class="form-control" id="editAccountName" placeholder="نام حساب">
            </div>
            <div class="form-group">
                <label class="form-label">موجودی (ریال):</label>
                <input type="number" class="form-control" id="editAccountBalance" placeholder="موجودی">
            </div>
            <div class="form-group">
                <label class="form-label">رنگ نمایش:</label>
                <input type="color" class="form-control" id="editAccountColor" value="#3498db">
            </div>
            <div style="display: flex; gap: 10px; margin-top: 20px;">
                <button type="button" class="btn btn-primary" onclick="saveAccountEdit()">
                    <i class="fas fa-check"></i>
                    ذخیره تغییرات
                </button>
                <button type="button" class="btn" style="background: #95a5a6; color: white;" onclick="closeAccountModal()">
                    <i class="fas fa-times"></i>
                    انصراف
                </button>
            </div>
        </div>
    </div>

    <!-- مودال ویرایش دسته‌بندی -->
    <div class="modal" id="categoryModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3 class="modal-title">ویرایش دسته‌بندی</h3>
                <button class="close-modal" onclick="closeCategoryModal()">&times;</button>
            </div>
            <div class="form-group">
                <label class="form-label">نام دسته‌بندی:</label>
                <input type="text" class="form-control" id="editCategoryName" placeholder="نام دسته‌بندی">
            </div>
            <div class="form-group">
                <label class="form-label">نوع:</label>
                <select class="form-control" id="editCategoryType">
                    <option value="income">درآمد</option>
                    <option value="expense">هزینه</option>
                    <option value="both">هر دو</option>
                </select>
            </div>
            <div class="form-group">
                <label class="form-label">رنگ نمایش:</label>
                <input type="color" class="form-control" id="editCategoryColor" value="#666666">
            </div>
            <div class="form-group">
                <label class="form-label">آیکون:</label>
                <select class="form-control" id="editCategoryIcon">
                    <option value="💰">💰 پول</option>
                    <option value="🛠️">🛠️ خدمات</option>
                    <option value="👨‍💼">👨‍💼 حقوق</option>
                    <option value="🏢">🏢 اجاره</option>
                    <option value="📦">📦 مواد</option>
                    <option value="📊">📊 متفرقه</option>
                    <option value="📢">📢 تبلیغات</option>
                    <option value="🚚">🚚 حمل و نقل</option>
                </select>
            </div>
            <div style="display: flex; gap: 10px; margin-top: 20px;">
                <button type="button" class="btn btn-primary" onclick="saveCategoryEdit()">
                    <i class="fas fa-check"></i>
                    ذخیره تغییرات
                </button>
                <button type="button" class="btn" style="background: #95a5a6; color: white;" onclick="closeCategoryModal()">
                    <i class="fas fa-times"></i>
                    انصراف
                </button>
            </div>
        </div>
    </div>

    <!-- مودال ویرایش تراکنش -->
    <div class="modal" id="transactionModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3 class="modal-title">ویرایش تراکنش</h3>
                <button class="close-modal" onclick="closeTransactionModal()">&times;</button>
            </div>
            <div class="form-group">
                <label class="form-label">نوع تراکنش:</label>
                <select class="form-control" id="editTransactionType" onchange="toggleEditTransactionFields()">
                    <option value="income">درآمد</option>
                    <option value="expense">هزینه</option>
                    <option value="transfer">انتقال</option>
                </select>
            </div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px;" id="editAccountFields">
                <div class="form-group" id="editFromAccountGroup">
                    <label class="form-label">از حساب:</label>
                    <select class="form-control" id="editFromAccount">
                        <!-- حساب‌ها در اینجا پر می‌شوند -->
                    </select>
                </div>
                <div class="form-group" id="editToAccountGroup">
                    <label class="form-label">به حساب:</label>
                    <select class="form-control" id="editToAccount">
                        <!-- حساب‌ها در اینجا پر می‌شوند -->
                    </select>
                </div>
            </div>
            <div class="form-group">
                <label class="form-label">مبلغ (ریال):</label>
                <input type="number" class="form-control" id="editTransactionAmount" placeholder="مبلغ را وارد کنید">
            </div>
            <div class="form-group">
                <label class="form-label">دسته‌بندی:</label>
                <select class="form-control" id="editTransactionCategory">
                    <!-- دسته‌بندی‌ها در اینجا پر می‌شوند -->
                </select>
            </div>
            <div class="form-group">
                <label class="form-label">شرح تراکنش:</label>
                <textarea class="form-control" id="editTransactionDescription" rows="3" placeholder="شرح کامل تراکنش"></textarea>
            </div>
            <div style="display: flex; gap: 10px; margin-top: 20px;">
                <button type="button" class="btn btn-primary" onclick="saveTransactionEdit()">
                    <i class="fas fa-check"></i>
                    ذخیره تغییرات
                </button>
                <button type="button" class="btn" style="background: #95a5a6; color: white;" onclick="closeTransactionModal()">
                    <i class="fas fa-times"></i>
                    انصراف
                </button>
            </div>
        </div>
    </div>

    <script>
        // متغیرهای سراسری برای ذخیره داده‌ها
        window.accounts = [];
        window.categories = [];
        window.currentEditingId = null;
        window.calculationHistory = [];

        // توابع مدیریت بخش‌ها
        function showSection(sectionName) {
            // مخفی کردن تمام بخش‌ها
            document.querySelectorAll('[id$="Section"]').forEach(section => {
                section.style.display = 'none';
            });
            
            // نمایش بخش انتخاب شده
            document.getElementById(sectionName + 'Section').style.display = 'block';
            
            // به روزرسانی عنوان
            const titles = {
                'dashboard': 'داشبورد مالی',
                'calculator': 'ماشین حساب هوشمند',
                'aiAnalysis': 'تحلیل هوش مصنوعی',
                'transactions': 'مدیریت تراکنش‌ها',
                'accounts': 'مدیریت حساب‌ها',
                'categories': 'مدیریت دسته‌بندی‌ها',
                'reports': 'گزارشات مالی',
                'analysis': 'تحلیل مالی',
                'settings': 'تنظیمات سیستم'
            };
            
            const subtitles = {
                'dashboard': 'نمای کلی وضعیت مالی شما',
                'calculator': 'محاسبات سریع و تخصصی مالی',
                'aiAnalysis': 'تحلیل هوشمند نمودارها و پیش‌بینی بازار',
                'transactions': 'ثبت و مدیریت تراکنش‌های مالی',
                'accounts': 'مدیریت حساب‌های مالی',
                'categories': 'مدیریت دسته‌بندی‌های مالی',
                'reports': 'گزارشات و آمار مالی',
                'analysis': 'تحلیل هوشمند وضعیت مالی',
                'settings': 'تنظیمات و پیکربندی سیستم'
            };
            
            document.getElementById('pageTitle').textContent = titles[sectionName];
            document.getElementById('pageSubtitle').textContent = subtitles[sectionName];
            
            // بارگذاری داده‌های مربوطه
            loadSectionData(sectionName);
        }

        // مدیریت نمایش فیلدهای تراکنش
        function toggleTransactionFields() {
            const type = document.getElementById('transactionType').value;
            const fromGroup = document.getElementById('fromAccountGroup');
            const toGroup = document.getElementById('toAccountGroup');
            
            if (type === 'income') {
                fromGroup.style.display = 'none';
                toGroup.style.display = 'block';
            } else if (type === 'expense') {
                fromGroup.style.display = 'block';
                toGroup.style.display = 'none';
            } else if (type === 'transfer') {
                fromGroup.style.display = 'block';
                toGroup.style.display = 'block';
            }
        }

        // مدیریت نمایش فیلدهای ویرایش تراکنش
        function toggleEditTransactionFields() {
            const type = document.getElementById('editTransactionType').value;
            const fromGroup = document.getElementById('editFromAccountGroup');
            const toGroup = document.getElementById('editToAccountGroup');
            
            if (type === 'income') {
                fromGroup.style.display = 'none';
                toGroup.style.display = 'block';
            } else if (type === 'expense') {
                fromGroup.style.display = 'block';
                toGroup.style.display = 'none';
            } else if (type === 'transfer') {
                fromGroup.style.display = 'block';
                toGroup.style.display = 'block';
            }
        }

        // مدیریت مودال ویرایش موجودی
        function openBalanceModal() {
            document.getElementById('balanceModal').style.display = 'flex';
            // پر کردن مقدار فعلی
            const currentBalance = document.querySelector('.stat-card.balance .stat-value').textContent;
            document.getElementById('newTotalBalance').value = currentBalance.replace(/[^0-9]/g, '');
        }

        function closeBalanceModal() {
            document.getElementById('balanceModal').style.display = 'none';
        }

        // مدیریت مودال ویرایش حساب
        function openAccountModal(accountId) {
            document.getElementById('accountModal').style.display = 'flex';
            window.currentEditingId = accountId;
            
            // پر کردن اطلاعات حساب
            const account = window.accounts.find(acc => acc.id === accountId);
            if (account) {
                document.getElementById('editAccountName').value = account.name;
                document.getElementById('editAccountBalance').value = account.current_balance;
                document.getElementById('editAccountColor').value = account.color;
            }
        }

        function closeAccountModal() {
            document.getElementById('accountModal').style.display = 'none';
            window.currentEditingId = null;
        }

        // مدیریت مودال ویرایش دسته‌بندی
        function openCategoryModal(categoryId) {
            document.getElementById('categoryModal').style.display = 'flex';
            window.currentEditingId = categoryId;
            
            // پر کردن اطلاعات دسته‌بندی
            const category = window.categories.find(cat => cat.id === categoryId);
            if (category) {
                document.getElementById('editCategoryName').value = category.name;
                document.getElementById('editCategoryType').value = category.category_type;
                document.getElementById('editCategoryColor').value = category.color;
                document.getElementById('editCategoryIcon').value = category.icon;
            }
        }

        function closeCategoryModal() {
            document.getElementById('categoryModal').style.display = 'none';
            window.currentEditingId = null;
        }

        // مدیریت مودال ویرایش تراکنش
        function openTransactionModal(transactionId) {
            document.getElementById('transactionModal').style.display = 'flex';
            window.currentEditingId = transactionId;
            
            // پر کردن اطلاعات تراکنش
            fetch(`/api/transactions/${transactionId}`)
                .then(response => response.json())
                .then(transaction => {
                    document.getElementById('editTransactionType').value = transaction.transaction_type;
                    document.getElementById('editTransactionAmount').value = transaction.amount;
                    document.getElementById('editTransactionDescription').value = transaction.description;
                    document.getElementById('editTransactionCategory').value = transaction.category_id;
                    
                    if (transaction.from_account_id) {
                        document.getElementById('editFromAccount').value = transaction.from_account_id;
                    }
                    if (transaction.to_account_id) {
                        document.getElementById('editToAccount').value = transaction.to_account_id;
                    }
                    
                    toggleEditTransactionFields();
                });
        }

        function closeTransactionModal() {
            document.getElementById('transactionModal').style.display = 'none';
            window.currentEditingId = null;
        }

        // بارگذاری داده‌ها
        async function loadSectionData(section) {
            try {
                const response = await fetch(`/api/${section}`);
                const data = await response.json();
                
                switch(section) {
                    case 'dashboard':
                        updateDashboard(data);
                        break;
                    case 'calculator':
                        await loadCalculatorHistory();
                        break;
                    case 'aiAnalysis':
                        await loadPreviousAnalyses();
                        break;
                    case 'transactions':
                        updateTransactions(data);
                        break;
                    case 'accounts':
                        updateAccounts(data);
                        break;
                    case 'categories':
                        updateCategories(data);
                        break;
                    case 'reports':
                        updateReports(data);
                        break;
                    case 'analysis':
                        updateAnalysis(data);
                        break;
                    case 'settings':
                        updateSettings(data);
                        break;
                }
            } catch (error) {
                console.error('خطا در بارگذاری داده‌ها:', error);
            }
        }

        // به روزرسانی داشبورد
        function updateDashboard(data) {
            // به روزرسانی آمار
            document.getElementById('statsGrid').innerHTML = `
                <div class="stat-card income">
                    <button class="balance-edit-btn" onclick="openEditModal('income')" title="ویرایش درآمد">
                        <i class="fas fa-edit"></i>
                    </button>
                    <div class="stat-icon">
                        <i class="fas fa-arrow-down"></i>
                    </div>
                    <div class="stat-value">${data.total_income.toLocaleString('fa-IR')} ریال</div>
                    <div class="stat-title">کل درآمد</div>
                </div>
                <div class="stat-card expense">
                    <button class="balance-edit-btn" onclick="openEditModal('expense')" title="ویرایش هزینه">
                        <i class="fas fa-edit"></i>
                    </button>
                    <div class="stat-icon">
                        <i class="fas fa-arrow-up"></i>
                    </div>
                    <div class="stat-value">${data.total_expense.toLocaleString('fa-IR')} ریال</div>
                    <div class="stat-title">کل هزینه</div>
                </div>
                <div class="stat-card balance">
                    <button class="balance-edit-btn" onclick="openBalanceModal()" title="ویرایش موجودی">
                        <i class="fas fa-edit"></i>
                    </button>
                    <div class="stat-icon">
                        <i class="fas fa-wallet"></i>
                    </div>
                    <div class="stat-value">${data.total_balance.toLocaleString('fa-IR')} ریال</div>
                    <div class="stat-title">موجودی کل</div>
                </div>
                <div class="stat-card profit">
                    <button class="balance-edit-btn" onclick="openEditModal('profit')" title="ویرایش سود">
                        <i class="fas fa-edit"></i>
                    </button>
                    <div class="stat-icon">
                        <i class="fas fa-chart-line"></i>
                    </div>
                    <div class="stat-value">${data.net_profit.toLocaleString('fa-IR')} ریال</div>
                    <div class="stat-title">سود خالص</div>
                </div>
                ${data.target_balance ? `
                <div class="stat-card target">
                    <div class="stat-icon">
                        <i class="fas fa-bullseye"></i>
                    </div>
                    <div class="stat-value">${data.target_balance.toLocaleString('fa-IR')} ریال</div>
                    <div class="stat-title">موجودی هدف</div>
                </div>
                ` : ''}
            `;

            // به روزرسانی تراکنش‌های اخیر
            let transactionsHtml = '';
            data.recent_transactions.forEach(transaction => {
                const typeBadge = transaction.transaction_type === 'income' ? 
                    '<span class="income-badge">درآمد</span>' : 
                    transaction.transaction_type === 'expense' ? 
                    '<span class="expense-badge">هزینه</span>' : 
                    '<span class="transfer-badge">انتقال</span>';
                
                transactionsHtml += `
                    <tr>
                        <td>${new Date(transaction.date).toLocaleDateString('fa-IR')}</td>
                        <td>${transaction.description}</td>
                        <td>${transaction.amount.toLocaleString('fa-IR')} ریال</td>
                        <td>${typeBadge}</td>
                        <td>${transaction.from_account_name || '-'}</td>
                        <td>${transaction.to_account_name || '-'}</td>
                        <td class="action-buttons">
                            <button onclick="openTransactionModal(${transaction.id})" class="btn btn-primary btn-sm edit-btn">ویرایش</button>
                            <button onclick="deleteTransaction(${transaction.id})" class="btn btn-primary btn-sm delete-btn">حذف</button>
                        </td>
                    </tr>
                `;
            });
            document.getElementById('recentTransactions').innerHTML = transactionsHtml;

            // رسم نمودار
            drawFinancialChart(data);
        }

        // به روزرسانی تنظیمات
        function updateSettings(data) {
            document.getElementById('targetBalance').value = data.target_balance || '';
            document.getElementById('balanceCalculationMethod').value = data.balance_method || 'auto';
            document.getElementById('manualIncome').value = data.manual_income || '';
            document.getElementById('manualExpense').value = data.manual_expense || '';
            document.getElementById('manualProfit').value = data.manual_profit || '';
        }

        // ذخیره موجودی هدف
        async function saveTargetBalance() {
            const targetBalance = parseFloat(document.getElementById('targetBalance').value);
            
            if (!targetBalance) {
                alert('لطفاً موجودی هدف را وارد کنید');
                return;
            }

            try {
                const response = await fetch('/api/settings/target-balance', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ target_balance: targetBalance })
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('موجودی هدف با موفقیت ذخیره شد!');
                    showSection('dashboard');
                } else {
                    alert('خطا در ذخیره موجودی هدف: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // ذخیره تنظیمات موجودی
        async function saveBalanceSettings() {
            const balanceMethod = document.getElementById('balanceCalculationMethod').value;

            try {
                const response = await fetch('/api/settings/balance-method', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ balance_method: balanceMethod })
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('تنظیمات با موفقیت ذخیره شد!');
                } else {
                    alert('خطا در ذخیره تنظیمات: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // ذخیره آمار دستی
        async function saveManualStats() {
            const manualIncome = parseFloat(document.getElementById('manualIncome').value) || 0;
            const manualExpense = parseFloat(document.getElementById('manualExpense').value) || 0;
            const manualProfit = parseFloat(document.getElementById('manualProfit').value) || 0;

            try {
                const response = await fetch('/api/settings/manual-stats', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ 
                        manual_income: manualIncome,
                        manual_expense: manualExpense,
                        manual_profit: manualProfit
                    })
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('آمار دستی با موفقیت ذخیره شد!');
                    showSection('dashboard');
                } else {
                    alert('خطا در ذخیره آمار دستی: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // باز کردن مودال ویرایش آمار
        function openEditModal(type) {
            let currentValue = 0;
            let title = '';
            
            switch(type) {
                case 'income':
                    currentValue = document.querySelector('.stat-card.income .stat-value').textContent;
                    title = 'ویرایش درآمد کل';
                    break;
                case 'expense':
                    currentValue = document.querySelector('.stat-card.expense .stat-value').textContent;
                    title = 'ویرایش هزینه کل';
                    break;
                case 'profit':
                    currentValue = document.querySelector('.stat-card.profit .stat-value').textContent;
                    title = 'ویرایش سود خالص';
                    break;
            }
            
            const newValue = prompt(`${title} (ریال):`, currentValue.replace(/[^0-9]/g, ''));
            
            if (newValue !== null) {
                updateFinancialStat(type, parseFloat(newValue));
            }
        }

        // به روزرسانی آمار مالی
        async function updateFinancialStat(type, value) {
            try {
                const response = await fetch('/api/financial-stats', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ 
                        stat_type: type,
                        value: value
                    })
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('آمار با موفقیت به روز شد!');
                    showSection('dashboard');
                } else {
                    alert('خطا در به روزرسانی آمار: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // به روزرسانی موجودی کل
        async function updateTotalBalance() {
            const newBalance = parseFloat(document.getElementById('newTotalBalance').value);
            const updateMethod = document.getElementById('balanceUpdateMethod').value;

            if (!newBalance) {
                alert('لطفاً موجودی جدید را وارد کنید');
                return;
            }

            try {
                const response = await fetch('/api/balance/total', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ 
                        new_balance: newBalance,
                        update_method: updateMethod
                    })
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('موجودی کل با موفقیت به روز شد!');
                    closeBalanceModal();
                    showSection('dashboard');
                } else {
                    alert('خطا در به روزرسانی موجودی: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // رسم نمودار مالی
        function drawFinancialChart(data) {
            const ctx = document.getElementById('financialChart').getContext('2d');
            if (window.financialChart) {
                window.financialChart.destroy();
            }
            window.financialChart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: ['درآمد', 'هزینه'],
                    datasets: [{
                        data: [data.total_income, data.total_expense],
                        backgroundColor: ['#4cc9f0', '#f72585'],
                        borderWidth: 2,
                        borderColor: '#fff'
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            rtl: true
                        }
                    }
                }
            });
        }

        // ==================== ماشین حساب ====================
        let currentDisplay = '0';
        let shouldResetDisplay = false;

        function updateDisplay() {
            const display = document.getElementById('calcDisplay');
            display.textContent = currentDisplay;
        }

        function appendToDisplay(value) {
            if (currentDisplay === '0' || shouldResetDisplay) {
                currentDisplay = value;
                shouldResetDisplay = false;
            } else {
                currentDisplay += value;
            }
            updateDisplay();
        }

        function clearCalculator() {
            currentDisplay = '0';
            updateDisplay();
        }

        async function calculateResult() {
            try {
                // جایگزینی عملگرها برای eval
                let expression = currentDisplay.replace(/×/g, '*').replace(/÷/g, '/');
                
                // ارسال به سرور برای محاسبه
                const response = await fetch('/api/calculator/calculate', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ expression: expression })
                });
                
                const result = await response.json();
                
                if (result.error) {
                    currentDisplay = 'خطا';
                } else {
                    currentDisplay = result.result.toString();
                    await loadCalculatorHistory(); // به روزرسانی تاریخچه
                }
                
                updateDisplay();
                shouldResetDisplay = true;
                
            } catch (error) {
                currentDisplay = 'خطا';
                updateDisplay();
                shouldResetDisplay = true;
            }
        }

        async function loadCalculatorHistory() {
            try {
                const response = await fetch('/api/calculator/history');
                const data = await response.json();
                
                const historyContainer = document.getElementById('calculationHistory');
                let historyHTML = '';
                
                if (data.history && data.history.length > 0) {
                    data.history.forEach(item => {
                        historyHTML += `
                            <div class="history-item">
                                <span>${item.expression} = <strong>${item.result}</strong></span>
                                <small>${new Date(item.created_at).toLocaleString('fa-IR')}</small>
                            </div>
                        `;
                    });
                } else {
                    historyHTML = '<p>هیچ محاسبه‌ای انجام نشده است</p>';
                }
                
                historyContainer.innerHTML = historyHTML;
            } catch (error) {
                console.error('خطا در بارگذاری تاریخچه:', error);
            }
        }

        async function clearCalculationHistory() {
            if (confirm('آیا از پاک کردن تاریخچه محاسبات اطمینان دارید؟')) {
                try {
                    const response = await fetch('/api/calculator/clear-history', {
                        method: 'POST'
                    });
                    
                    if (response.ok) {
                        await loadCalculatorHistory();
                        alert('تاریخچه محاسبات پاک شد');
                    }
                } catch (error) {
                    alert('خطا در پاک کردن تاریخچه');
                }
            }
        }

        // محاسبات مالی تخصصی
        async function calculateProfitMargin() {
            const revenue = parseFloat(document.getElementById('revenue').value);
            const cost = parseFloat(document.getElementById('cost').value);
            
            if (!revenue || !cost) {
                alert('لطفاً مقادیر درآمد و هزینه را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/calculator/financial', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        type: 'profit_margin',
                        revenue: revenue,
                        cost: cost
                    })
                });
                
                const result = await response.json();
                
                // نمایش نتیجه
                const resultDiv = document.createElement('div');
                resultDiv.className = 'financial-result';
                resultDiv.innerHTML = `<strong>نتیجه:</strong> ${result.result}`;
                document.querySelector('#revenue').closest('.form-group').appendChild(resultDiv);
                
                // به روزرسانی تاریخچه
                await loadCalculatorHistory();
                
            } catch (error) {
                alert('خطا در محاسبه');
            }
        }

        async function calculateROI() {
            const investment = parseFloat(document.getElementById('investment').value);
            const gain = parseFloat(document.getElementById('gain').value);
            
            if (!investment || !gain) {
                alert('لطفاً مقادیر سرمایه‌گذاری و سود را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/calculator/financial', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        type: 'roi',
                        investment: investment,
                        gain: gain
                    })
                });
                
                const result = await response.json();
                
                const resultDiv = document.createElement('div');
                resultDiv.className = 'financial-result';
                resultDiv.innerHTML = `<strong>نتیجه:</strong> ${result.result}`;
                document.querySelector('#investment').closest('.form-group').appendChild(resultDiv);
                
                await loadCalculatorHistory();
                
            } catch (error) {
                alert('خطا در محاسبه');
            }
        }

        async function calculateCompoundInterest() {
            const principal = parseFloat(document.getElementById('principal').value);
            const rate = parseFloat(document.getElementById('rate').value);
            const time = parseFloat(document.getElementById('time').value);
            
            if (!principal || !rate || !time) {
                alert('لطفاً تمام مقادیر را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/calculator/financial', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        type: 'compound_interest',
                        principal: principal,
                        rate: rate,
                        time: time
                    })
                });
                
                const result = await response.json();
                
                const resultDiv = document.createElement('div');
                resultDiv.className = 'financial-result';
                resultDiv.innerHTML = `<strong>نتیجه:</strong> ${result.result}`;
                document.querySelector('#principal').closest('.form-group').appendChild(resultDiv);
                
                await loadCalculatorHistory();
                
            } catch (error) {
                alert('خطا در محاسبه');
            }
        }

        async function calculateLoanPayment() {
            const loanAmount = parseFloat(document.getElementById('loanAmount').value);
            const loanRate = parseFloat(document.getElementById('loanRate').value);
            const loanMonths = parseFloat(document.getElementById('loanMonths').value);
            
            if (!loanAmount || !loanRate || !loanMonths) {
                alert('لطفاً تمام مقادیر را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/calculator/financial', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        type: 'loan_payment',
                        principal: loanAmount,
                        rate: loanRate,
                        months: loanMonths
                    })
                });
                
                const result = await response.json();
                
                const resultDiv = document.createElement('div');
                resultDiv.className = 'financial-result';
                resultDiv.innerHTML = `<strong>نتیجه:</strong> ${result.result}`;
                document.querySelector('#loanAmount').closest('.form-group').appendChild(resultDiv);
                
                await loadCalculatorHistory();
                
            } catch (error) {
                alert('خطا در محاسبه');
            }
        }

        // ==================== تحلیل هوش مصنوعی ====================
        async function analyzeWithAI() {
            const description = document.getElementById('chartDescription').value;
            const analysisType = document.getElementById('analysisType').value;
            
            if (!description) {
                alert('لطفاً توصیف نمودار را وارد کنید');
                return;
            }
            
            // نمایش اسپینر لودینگ
            document.getElementById('aiLoading').style.display = 'block';
            document.getElementById('aiAnalysisResult').style.display = 'none';
            
            try {
                const response = await fetch('/api/ai/analyze', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        description: description,
                        analysis_type: analysisType
                    })
                });
                
                const result = await response.json();
                
                // مخفی کردن اسپینر
                document.getElementById('aiLoading').style.display = 'none';
                
                if (result.error) {
                    alert('خطا در تحلیل: ' + result.error);
                } else {
                    displayAIResult(result);
                    await loadPreviousAnalyses(); // به روزرسانی تحلیل‌های قبلی
                }
                
            } catch (error) {
                document.getElementById('aiLoading').style.display = 'none';
                alert('خطا در تحلیل هوش مصنوعی');
            }
        }

        function displayAIResult(result) {
            const resultContainer = document.getElementById('aiAnalysisResult');
            const predictionClass = `prediction-${result.prediction === 'سود' ? 'profit' : result.prediction === 'ضرر' ? 'loss' : 'neutral'}`;
            const confidenceClass = `confidence-${result.prediction === 'سود' ? 'profit' : result.prediction === 'ضرر' ? 'loss' : 'neutral'}`;
            
            resultContainer.innerHTML = `
                <div class="ai-result ${predictionClass}">
                    <h4>🧠 نتیجه تحلیل هوش مصنوعی</h4>
                    <div class="confidence-bar">
                        <div class="confidence-fill ${confidenceClass}" style="width: ${result.confidence}%"></div>
                    </div>
                    <p><strong>سطح اطمینان:</strong> ${result.confidence}%</p>
                    <p><strong>پیش‌بینی:</strong> ${result.prediction}</p>
                    <p><strong>تعداد کلمات کلیدی مثبت:</strong> ${result.positive_keywords_found}</p>
                    <p><strong>تعداد کلمات کلیدی منفی:</strong> ${result.negative_keywords_found}</p>
                    <div style="white-space: pre-line; margin-top: 15px; background: white; padding: 15px; border-radius: 8px; line-height: 1.6;">
                        ${result.analysis}
                    </div>
                </div>
            `;
            
            resultContainer.style.display = 'block';
        }

        async function loadPreviousAnalyses() {
            try {
                const response = await fetch('/api/ai/history');
                const data = await response.json();
                
                const container = document.getElementById('previousAnalyses');
                
                if (data.analyses && data.analyses.length > 0) {
                    let html = '';
                    data.analyses.forEach((analysis, index) => {
                        const predictionClass = `prediction-${analysis.prediction_type === 'سود' ? 'profit' : analysis.prediction_type === 'ضرر' ? 'loss' : 'neutral'}`;
                        
                        html += `
                            <div class="analysis-history-item ${predictionClass}" onclick="loadAnalysisDetail(${analysis.id})">
                                <div><strong>${analysis.chart_description.substring(0, 100)}...</strong></div>
                                <div>
                                    <small>${new Date(analysis.created_at).toLocaleString('fa-IR')}</small>
                                    <span class="badge">${analysis.prediction_type} (${analysis.confidence_level}%)</span>
                                </div>
                            </div>
                        `;
                    });
                    container.innerHTML = html;
                } else {
                    container.innerHTML = '<p>هیچ تحلیلی انجام نشده است</p>';
                }
            } catch (error) {
                console.error('خطا در بارگذاری تحلیل‌های قبلی:', error);
            }
        }

        async function loadAnalysisDetail(analysisId) {
            try {
                const response = await fetch(`/api/ai/analysis/${analysisId}`);
                const analysis = await response.json();
                
                // پر کردن فرم با تحلیل انتخاب شده
                document.getElementById('chartDescription').value = analysis.chart_description;
                document.getElementById('analysisType').value = analysis.analysis_type || 'general';
                
                // نمایش نتیجه
                const result = {
                    prediction: analysis.prediction_type,
                    confidence: analysis.confidence_level,
                    analysis: analysis.analysis_result,
                    positive_keywords_found: 0,
                    negative_keywords_found: 0
                };
                
                displayAIResult(result);
                
            } catch (error) {
                alert('خطا در بارگذاری تحلیل');
            }
        }

        // بارگذاری اولیه
        document.addEventListener('DOMContentLoaded', function() {
            showSection('dashboard');
            
            // بارگذاری حساب‌ها و دسته‌بندی‌ها برای dropdownها
            loadAccountsForSelect();
            loadCategoriesForSelect();
        });

        // بارگذاری حساب‌ها برای dropdown
        async function loadAccountsForSelect() {
            try {
                const response = await fetch('/api/accounts');
                const data = await response.json();
                
                window.accounts = data.accounts;
                
                let options = '';
                data.accounts.forEach(account => {
                    options += `<option value="${account.id}">${account.name} - ${account.current_balance.toLocaleString('fa-IR')} ریال</option>`;
                });
                
                // پر کردن تمام dropdownهای مربوط به حساب‌ها
                const accountSelects = ['fromAccount', 'toAccount', 'editFromAccount', 'editToAccount'];
                accountSelects.forEach(selectId => {
                    const selectElement = document.getElementById(selectId);
                    if (selectElement) {
                        selectElement.innerHTML = options;
                    }
                });
            } catch (error) {
                console.error('خطا در بارگذاری حساب‌ها:', error);
            }
        }

        // بارگذاری دسته‌بندی‌ها
        async function loadCategoriesForSelect() {
            try {
                const response = await fetch('/api/categories');
                const data = await response.json();
                
                window.categories = data.categories;
                
                let options = '';
                data.categories.forEach(category => {
                    options += `<option value="${category.id}">${category.icon} ${category.name}</option>`;
                });
                
                // پر کردن تمام dropdownهای مربوط به دسته‌بندی‌ها
                const categorySelects = ['transactionCategory', 'editTransactionCategory'];
                categorySelects.forEach(selectId => {
                    const selectElement = document.getElementById(selectId);
                    if (selectElement) {
                        selectElement.innerHTML = options;
                    }
                });
            } catch (error) {
                console.error('خطا در بارگذاری دسته‌بندی‌ها:', error);
            }
        }

        // ثبت تراکنش سریع
        async function addQuickTransaction() {
            const type = document.getElementById('quickType').value;
            const amount = parseFloat(document.getElementById('quickAmount').value);
            const description = document.getElementById('quickDescription').value;

            if (!amount || !description) {
                alert('لطفاً مبلغ و شرح تراکنش را وارد کنید');
                return;
            }

            // استفاده از حساب‌ها و دسته‌بندی‌های پیش‌فرض برای تراکنش سریع
            const accounts = window.accounts || [];
            const categories = window.categories || [];

            if (accounts.length === 0) {
                alert('لطفاً ابتدا یک حساب ایجاد کنید');
                return;
            }

            let fromAccountId = null;
            let toAccountId = null;
            let categoryId = null;

            if (type === 'income') {
                toAccountId = accounts[0].id;
                categoryId = categories.find(c => c.category_type === 'income' || c.category_type === 'both')?.id;
            } else if (type === 'expense') {
                fromAccountId = accounts[0].id;
                categoryId = categories.find(c => c.category_type === 'expense' || c.category_type === 'both')?.id;
            } else if (type === 'transfer') {
                if (accounts.length < 2) {
                    alert('برای انتقال نیاز به حداقل دو حساب دارید');
                    return;
                }
                fromAccountId = accounts[0].id;
                toAccountId = accounts[1].id;
                categoryId = categories.find(c => c.category_type === 'both')?.id;
            }

            if (!categoryId) {
                alert('لطفاً ابتدا یک دسته‌بندی مناسب ایجاد کنید');
                return;
            }

            const formData = {
                from_account_id: fromAccountId,
                to_account_id: toAccountId,
                amount: amount,
                category_id: categoryId,
                description: description,
                transaction_type: type
            };

            try {
                const response = await fetch('/api/transactions', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(formData)
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('تراکنش سریع با موفقیت ثبت شد!');
                    // پاک کردن فرم
                    document.getElementById('quickAmount').value = '';
                    document.getElementById('quickDescription').value = '';
                    // بارگذاری مجدد داده‌ها
                    showSection('dashboard');
                } else {
                    alert('خطا در ثبت تراکنش: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // ثبت تراکنش جدید
        async function saveTransaction() {
            const type = document.getElementById('transactionType').value;
            const fromAccount = document.getElementById('fromAccount').value;
            const toAccount = document.getElementById('toAccount').value;
            const amount = parseFloat(document.getElementById('transactionAmount').value);
            const category = document.getElementById('transactionCategory').value;
            const description = document.getElementById('transactionDescription').value;

            if (!amount || !description) {
                alert('لطفاً مبلغ و شرح تراکنش را وارد کنید');
                return;
            }

            const formData = {
                from_account_id: type === 'income' ? null : fromAccount,
                to_account_id: type === 'expense' ? null : toAccount,
                amount: amount,
                category_id: category,
                description: description,
                transaction_type: type
            };

            try {
                const response = await fetch('/api/transactions', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(formData)
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('تراکنش با موفقیت ثبت شد!');
                    // پاک کردن فرم
                    document.getElementById('transactionAmount').value = '';
                    document.getElementById('transactionDescription').value = '';
                    // بارگذاری مجدد داده‌ها
                    showSection('dashboard');
                } else {
                    alert('خطا در ثبت تراکنش: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // افزودن حساب جدید
        async function addAccount() {
            const name = document.getElementById('accountName').value;
            const balance = parseFloat(document.getElementById('accountBalance').value);
            const color = document.getElementById('accountColor').value;
            
            if (!name) {
                alert('لطفاً نام حساب را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/accounts', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({
                        name, 
                        initial_balance: balance, 
                        current_balance: balance, 
                        color,
                        account_type: 'general'
                    })
                });
                
                if (response.ok) {
                    alert('حساب با موفقیت اضافه شد');
                    document.getElementById('accountName').value = '';
                    document.getElementById('accountBalance').value = '';
                    loadSectionData('accounts');
                    loadAccountsForSelect();
                }
            } catch (error) {
                alert('خطا در اضافه کردن حساب');
            }
        }

        // افزودن دسته‌بندی جدید
        async function addCategory() {
            const name = document.getElementById('categoryName').value;
            const type = document.getElementById('categoryType').value;
            const color = document.getElementById('categoryColor').value;
            const icon = document.getElementById('categoryIcon').value;
            
            if (!name) {
                alert('لطفاً نام دسته‌بندی را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch('/api/categories', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({
                        name, 
                        category_type: type, 
                        color,
                        icon
                    })
                });
                
                if (response.ok) {
                    alert('دسته‌بندی با موفقیت اضافه شد');
                    document.getElementById('categoryName').value = '';
                    loadSectionData('categories');
                    loadCategoriesForSelect();
                }
            } catch (error) {
                alert('خطا در اضافه کردن دسته‌بندی');
            }
        }

        // ویرایش حساب
        async function saveAccountEdit() {
            const name = document.getElementById('editAccountName').value;
            const balance = parseFloat(document.getElementById('editAccountBalance').value);
            const color = document.getElementById('editAccountColor').value;
            
            if (!name) {
                alert('لطفاً نام حساب را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch(`/api/accounts/${window.currentEditingId}`, {
                    method: 'PUT',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({
                        name, 
                        current_balance: balance, 
                        color
                    })
                });
                
                if (response.ok) {
                    alert('حساب با موفقیت ویرایش شد');
                    closeAccountModal();
                    loadSectionData('accounts');
                    loadAccountsForSelect();
                }
            } catch (error) {
                alert('خطا در ویرایش حساب');
            }
        }

        // ویرایش دسته‌بندی
        async function saveCategoryEdit() {
            const name = document.getElementById('editCategoryName').value;
            const type = document.getElementById('editCategoryType').value;
            const color = document.getElementById('editCategoryColor').value;
            const icon = document.getElementById('editCategoryIcon').value;
            
            if (!name) {
                alert('لطفاً نام دسته‌بندی را وارد کنید');
                return;
            }
            
            try {
                const response = await fetch(`/api/categories/${window.currentEditingId}`, {
                    method: 'PUT',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({
                        name, 
                        category_type: type, 
                        color,
                        icon
                    })
                });
                
                if (response.ok) {
                    alert('دسته‌بندی با موفقیت ویرایش شد');
                    closeCategoryModal();
                    loadSectionData('categories');
                    loadCategoriesForSelect();
                }
            } catch (error) {
                alert('خطا در ویرایش دسته‌بندی');
            }
        }

        // ویرایش تراکنش
        async function saveTransactionEdit() {
            const type = document.getElementById('editTransactionType').value;
            const fromAccount = document.getElementById('editFromAccount').value;
            const toAccount = document.getElementById('editToAccount').value;
            const amount = parseFloat(document.getElementById('editTransactionAmount').value);
            const category = document.getElementById('editTransactionCategory').value;
            const description = document.getElementById('editTransactionDescription').value;

            if (!amount || !description) {
                alert('لطفاً مبلغ و شرح تراکنش را وارد کنید');
                return;
            }

            const formData = {
                from_account_id: type === 'income' ? null : fromAccount,
                to_account_id: type === 'expense' ? null : toAccount,
                amount: amount,
                category_id: category,
                description: description,
                transaction_type: type
            };

            try {
                const response = await fetch(`/api/transactions/${window.currentEditingId}`, {
                    method: 'PUT',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(formData)
                });

                const result = await response.json();
                
                if (response.ok) {
                    alert('تراکنش با موفقیت ویرایش شد!');
                    closeTransactionModal();
                    loadSectionData('transactions');
                    showSection('dashboard');
                } else {
                    alert('خطا در ویرایش تراکنش: ' + result.error);
                }
            } catch (error) {
                alert('خطا در ارتباط با سرور');
            }
        }

        // حذف حساب
        async function deleteAccount(id) {
            if (confirm('آیا از حذف این حساب اطمینان دارید؟ این عمل قابل بازگشت نیست.')) {
                try {
                    const response = await fetch(`/api/accounts/${id}`, {
                        method: 'DELETE'
                    });
                    
                    if (response.ok) {
                        alert('حساب با موفقیت حذف شد');
                        loadSectionData('accounts');
                        loadAccountsForSelect();
                    } else {
                        const result = await response.json();
                        alert('خطا در حذف حساب: ' + result.error);
                    }
                } catch (error) {
                    alert('خطا در ارتباط با سرور');
                }
            }
        }

        // حذف دسته‌بندی
        async function deleteCategory(id) {
            if (confirm('آیا از حذف این دسته‌بندی اطمینان دارید؟ این عمل قابل بازگشت نیست.')) {
                try {
                    const response = await fetch(`/api/categories/${id}`, {
                        method: 'DELETE'
                    });
                    
                    if (response.ok) {
                        alert('دسته‌بندی با موفقیت حذف شد');
                        loadSectionData('categories');
                        loadCategoriesForSelect();
                    } else {
                        const result = await response.json();
                        alert('خطا در حذف دسته‌بندی: ' + result.error);
                    }
                } catch (error) {
                    alert('خطا در ارتباط با سرور');
                }
            }
        }

        // حذف تراکنش
        async function deleteTransaction(id) {
            if (confirm('آیا از حذف این تراکنش اطمینان دارید؟ این عمل قابل بازگشت نیست.')) {
                try {
                    const response = await fetch(`/api/transactions/${id}`, {
                        method: 'DELETE'
                    });
                    
                    if (response.ok) {
                        alert('تراکنش با موفقیت حذف شد');
                        loadSectionData('transactions');
                        showSection('dashboard');
                    } else {
                        alert('خطا در حذف تراکنش');
                    }
                } catch (error) {
                    alert('خطا در ارتباط با سرور');
                }
            }
        }

        // به روزرسانی لیست تراکنش‌ها
        function updateTransactions(data) {
            let transactionsHtml = '';
            data.transactions.forEach(transaction => {
                const typeBadge = transaction.transaction_type === 'income' ? 
                    '<span class="income-badge">درآمد</span>' : 
                    transaction.transaction_type === 'expense' ? 
                    '<span class="expense-badge">هزینه</span>' : 
                    '<span class="transfer-badge">انتقال</span>';
                
                transactionsHtml += `
                    <tr>
                        <td>${new Date(transaction.date).toLocaleDateString('fa-IR')}</td>
                        <td>${typeBadge}</td>
                        <td>${transaction.description}</td>
                        <td>${transaction.amount.toLocaleString('fa-IR')} ریال</td>
                        <td>${transaction.from_account_name || '-'}</td>
                        <td>${transaction.to_account_name || '-'}</td>
                        <td>${transaction.category_name || '-'}</td>
                        <td class="action-buttons">
                            <button onclick="openTransactionModal(${transaction.id})" class="btn btn-primary btn-sm edit-btn">ویرایش</button>
                            <button onclick="deleteTransaction(${transaction.id})" class="btn btn-primary btn-sm delete-btn">حذف</button>
                        </td>
                    </tr>
                `;
            });
            document.getElementById('allTransactions').innerHTML = transactionsHtml;
        }

        // به روزرسانی لیست حساب‌ها
        function updateAccounts(data) {
            let accountsHtml = '';
            data.accounts.forEach(account => {
                accountsHtml += `
                    <tr>
                        <td>${account.name}</td>
                        <td>${account.account_type}</td>
                        <td>${account.current_balance.toLocaleString('fa-IR')} ریال</td>
                        <td><div style="width: 20px; height: 20px; background: ${account.color}; border-radius: 4px;"></div></td>
                        <td class="action-buttons">
                            <button onclick="openAccountModal(${account.id})" class="btn btn-primary btn-sm edit-btn">ویرایش</button>
                            <button onclick="deleteAccount(${account.id})" class="btn btn-primary btn-sm delete-btn">حذف</button>
                        </td>
                    </tr>
                `;
            });
            document.getElementById('accountsTable').innerHTML = accountsHtml;
        }

        // به روزرسانی لیست دسته‌بندی‌ها
        function updateCategories(data) {
            let categoriesHtml = '';
            data.categories.forEach(category => {
                categoriesHtml += `
                    <tr>
                        <td>${category.name}</td>
                        <td>${category.category_type}</td>
                        <td><div style="width: 20px; height: 20px; background: ${category.color}; border-radius: 4px;"></div></td>
                        <td>${category.icon}</td>
                        <td class="action-buttons">
                            <button onclick="openCategoryModal(${category.id})" class="btn btn-primary btn-sm edit-btn">ویرایش</button>
                            <button onclick="deleteCategory(${category.id})" class="btn btn-primary btn-sm delete-btn">حذف</button>
                        </td>
                    </tr>
                `;
            });
            document.getElementById('categoriesTable').innerHTML = categoriesHtml;
        }

        // به روزرسانی گزارشات
        function updateReports(data) {
            const ctx = document.getElementById('incomeExpenseChart').getContext('2d');
            if (window.incomeExpenseChart) {
                window.incomeExpenseChart.destroy();
            }
            
            window.incomeExpenseChart = new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: data.labels || ['درآمد', 'هزینه'],
                    datasets: [
                        {
                            label: 'درآمد',
                            data: [data.total_income],
                            backgroundColor: '#4cc9f0'
                        },
                        {
                            label: 'هزینه',
                            data: [data.total_expense],
                            backgroundColor: '#f72585'
                        }
                    ]
                },
                options: {
                    responsive: true,
                    scales: {
                        x: {
                            ticks: {
                                font: {
                                    family: 'Segoe UI'
                                }
                            }
                        },
                        y: {
                            ticks: {
                                font: {
                                    family: 'Segoe UI'
                                }
                            }
                        }
                    }
                }
            });
        }

        // به روزرسانی تحلیل
        function updateAnalysis(data) {
            const healthColors = {
                'عالی': '#27ae60',
                'خوب': '#2ecc71', 
                'نیاز به بهبود': '#e74c3c'
            };

            document.getElementById('financialAnalysis').innerHTML = `
                <div class="stats-grid">
                    <div class="stat-card">
                        <div class="stat-icon" style="background: rgba(76, 201, 240, 0.1); color: #4cc9f0;">
                            <i class="fas fa-percentage"></i>
                        </div>
                        <div class="stat-value">${data.profit_margin}%</div>
                        <div class="stat-title">حاشیه سود</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-icon" style="background: rgba(39, 174, 96, 0.1); color: #27ae60;">
                            <i class="fas fa-heart"></i>
                        </div>
                        <div class="stat-value" style="color: ${healthColors[data.financial_health]}">${data.financial_health}</div>
                        <div class="stat-title">سلامت مالی</div>
                    </div>
                </div>
                <div style="margin-top: 20px;">
                    <h3>توصیه‌های مالی:</h3>
                    <ul style="margin-top: 10px; padding-right: 20px;">
                        ${data.recommendations.map(rec => `<li>${rec}</li>`).join('')}
                    </ul>
                </div>
            `;
        }
    </script>
</body>
</html>
'''

# ==================== API ROUTES ====================


@app.route('/')
def index():
    if 'username' not in session:
        return redirect('/login')
    return COMBINED_ADVANCED_HTML


@app.route('/api/dashboard')
def get_dashboard():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    user_manager.log_user_action(
        session['username'], 'dashboard_access', 'Accessed dashboard', request.remote_addr)

    db = get_db()

    # آمار کلی
    total_income = db.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'income'"
    ).fetchone()[0] or 0

    total_expense = db.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'expense'"
    ).fetchone()[0] or 0

    # بررسی تنظیمات موجودی دستی
    manual_balance_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'manual_total_balance'"
    ).fetchone()

    if manual_balance_setting and manual_balance_setting[0]:
        total_balance = float(manual_balance_setting[0])
    else:
        total_balance = db.execute(
            "SELECT COALESCE(SUM(current_balance), 0) FROM accounts WHERE is_active = 1"
        ).fetchone()[0] or 0

    # بررسی موجودی هدف
    target_balance_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'target_balance'"
    ).fetchone()

    target_balance = float(
        target_balance_setting[0]) if target_balance_setting and target_balance_setting[0] else None

    net_profit = total_income - total_expense

    # تراکنش‌های اخیر
    recent_transactions = db.execute('''
        SELECT t.*, 
               fa.name as from_account_name,
               ta.name as to_account_name,
               c.name as category_name
        FROM transactions t
        LEFT JOIN accounts fa ON t.from_account_id = fa.id
        LEFT JOIN accounts ta ON t.to_account_id = ta.id
        LEFT JOIN categories c ON t.category_id = c.id
        ORDER BY t.date DESC 
        LIMIT 10
    ''').fetchall()

    transactions_list = []
    for trans in recent_transactions:
        transactions_list.append({
            'id': trans['id'],
            'amount': trans['amount'],
            'transaction_type': trans['transaction_type'],
            'description': trans['description'],
            'category_name': trans['category_name'],
            'date': trans['date'],
            'from_account_name': trans['from_account_name'],
            'to_account_name': trans['to_account_name']
        })

    return jsonify({
        'total_income': total_income,
        'total_expense': total_expense,
        'total_balance': total_balance,
        'target_balance': target_balance,
        'net_profit': net_profit,
        'recent_transactions': transactions_list
    })


@app.route('/api/settings')
def get_settings():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    db = get_db()

    settings = db.execute('SELECT * FROM settings').fetchall()
    settings_dict = {}

    for setting in settings:
        settings_dict[setting['key']] = setting['value']

    return jsonify({
        'target_balance': settings_dict.get('target_balance'),
        'balance_method': settings_dict.get('balance_calculation_method', 'auto'),
        'manual_income': settings_dict.get('manual_total_income'),
        'manual_expense': settings_dict.get('manual_total_expense'),
        'manual_profit': settings_dict.get('manual_net_profit')
    })


@app.route('/api/settings/target-balance', methods=['POST'])
def set_target_balance():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        target_balance = data.get('target_balance')

        user_manager.log_financial_activity(
            session['username'], 'set_target_balance', target_balance, None, None, 'Target balance set')

        db = get_db()

        # به روزرسانی یا درج تنظیمات موجودی هدف
        db.execute(
            'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
            ('target_balance', str(target_balance))
        )

        db.commit()
        return jsonify({'message': 'موجودی هدف با موفقیت ذخیره شد'})

    except Exception as e:
        user_manager.log_security_event(
            session['username'], 'settings_error', f'Error setting target balance: {str(e)}', request.remote_addr)
        return jsonify({'error': str(e)}), 400


@app.route('/api/settings/balance-method', methods=['POST'])
def set_balance_method():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        balance_method = data.get('balance_method')

        user_manager.log_user_action(session['username'], 'balance_method_change',
                                     f'Balance method changed to: {balance_method}', request.remote_addr)

        db = get_db()

        db.execute(
            'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
            ('balance_calculation_method', balance_method)
        )

        db.commit()
        return jsonify({'message': 'تنظیمات روش محاسبه موجودی ذخیره شد'})

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/settings/manual-stats', methods=['POST'])
def set_manual_stats():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        manual_income = data.get('manual_income')
        manual_expense = data.get('manual_expense')
        manual_profit = data.get('manual_profit')

        user_manager.log_financial_activity(session['username'], 'manual_stats_update', None, None, None,
                                            f'Manual stats updated: income={manual_income}, expense={manual_expense}, profit={manual_profit}')

        db = get_db()

        if manual_income is not None:
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_total_income', str(manual_income))
            )

        if manual_expense is not None:
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_total_expense', str(manual_expense))
            )

        if manual_profit is not None:
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_net_profit', str(manual_profit))
            )

        db.commit()
        return jsonify({'message': 'آمار دستی با موفقیت ذخیره شد'})

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/financial-stats', methods=['POST'])
def update_financial_stats():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        stat_type = data.get('stat_type')
        value = data.get('value')

        user_manager.log_financial_activity(
            session['username'], 'financial_stat_update', value, None, stat_type, f'Updated {stat_type} to {value}')

        db = get_db()

        if stat_type == 'income':
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_total_income', str(value))
            )
        elif stat_type == 'expense':
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_total_expense', str(value))
            )
        elif stat_type == 'profit':
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_net_profit', str(value))
            )

        db.commit()
        return jsonify({'message': 'آمار مالی با موفقیت به روز شد'})

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/balance/total', methods=['POST'])
def update_total_balance():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        new_balance = data.get('new_balance')
        update_method = data.get('update_method', 'adjust')

        user_manager.log_financial_activity(session['username'], 'total_balance_update', new_balance,
                                            None, None, f'Total balance updated to {new_balance} using {update_method} method')

        db = get_db()

        if update_method == 'set':
            # تنظیم مستقیم موجودی
            db.execute(
                'INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)',
                ('manual_total_balance', str(new_balance))
            )

        elif update_method == 'adjust':
            # تنظیم خودکار حساب‌ها
            current_total = db.execute(
                "SELECT COALESCE(SUM(current_balance), 0) FROM accounts WHERE is_active = 1"
            ).fetchone()[0] or 0

            if current_total == 0:
                # تقسیم مساوی بین حساب‌ها
                active_accounts = db.execute(
                    "SELECT id FROM accounts WHERE is_active = 1"
                ).fetchall()

                if active_accounts:
                    share = new_balance / len(active_accounts)
                    for account in active_accounts:
                        db.execute(
                            'UPDATE accounts SET current_balance = ? WHERE id = ?',
                            (share, account['id'])
                        )
            else:
                # تنظیم متناسب با موجودی فعلی
                ratio = new_balance / current_total
                accounts = db.execute(
                    "SELECT id, current_balance FROM accounts WHERE is_active = 1").fetchall()

                for account in accounts:
                    new_account_balance = account['current_balance'] * ratio
                    db.execute(
                        'UPDATE accounts SET current_balance = ? WHERE id = ?',
                        (new_account_balance, account['id'])
                    )

            # به روزرسانی تنظیمات برای استفاده از محاسبه خودکار
            db.execute(
                'DELETE FROM settings WHERE key = "manual_total_balance"')

        db.commit()
        return jsonify({'message': 'موجودی کل با موفقیت به روز شد'})

    except Exception as e:
        return jsonify({'error': str(e)}), 400

# ==================== AI ANALYSIS ROUTES ====================


@app.route('/api/ai/analyze', methods=['POST'])
def analyze_with_ai():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        description = data.get('description', '')
        analysis_type = data.get('analysis_type', 'general')

        if not description:
            return jsonify({'error': 'توصیف نمودار الزامی است'}), 400

        user_manager.log_user_action(session['username'], 'ai_analysis_request',
                                     f'AI analysis requested: {analysis_type}', request.remote_addr)

        # تحلیل با هوش مصنوعی
        analysis_result = ai_analyzer.analyze_chart_description(
            description, analysis_type)

        # ذخیره در پایگاه داده
        db = get_db()
        db.execute(
            'INSERT INTO ai_analysis_requests (chart_description, analysis_result, prediction_type, confidence_level, analysis_type) VALUES (?, ?, ?, ?, ?)',
            (description, analysis_result['analysis'], analysis_result['prediction'],
             analysis_result['confidence'], analysis_type)
        )
        db.commit()

        user_manager.log_financial_activity(session['username'], 'ai_analysis_completed', None, None, analysis_type,
                                            f'AI analysis completed: {analysis_result["prediction"]} with {analysis_result["confidence"]}% confidence')

        return jsonify(analysis_result)

    except Exception as e:
        user_manager.log_security_event(
            session['username'], 'ai_analysis_error', f'AI analysis error: {str(e)}', request.remote_addr)
        return jsonify({'error': str(e)}), 400


@app.route('/api/ai/history')
def get_ai_history():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()
        analyses = db.execute(
            'SELECT * FROM ai_analysis_requests ORDER BY created_at DESC LIMIT 10'
        ).fetchall()

        return jsonify({
            'analyses': [dict(analysis) for analysis in analyses]
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/ai/analysis/<int:analysis_id>')
def get_ai_analysis(analysis_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()
        analysis = db.execute(
            'SELECT * FROM ai_analysis_requests WHERE id = ?',
            (analysis_id,)
        ).fetchone()

        if analysis:
            return jsonify(dict(analysis))
        else:
            return jsonify({'error': 'تحلیل یافت نشد'}), 404

    except Exception as e:
        return jsonify({'error': str(e)}), 400

# ==================== CALCULATOR ROUTES ====================


@app.route('/api/calculator/calculate', methods=['POST'])
def calculate_expression():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        expression = data.get('expression', '')

        if not expression:
            return jsonify({'error': 'عبارت ریاضی الزامی است'}), 400

        user_manager.log_user_action(
            session['username'], 'calculator_usage', f'Calculator expression: {expression}', request.remote_addr)

        result = calculator.calculate(expression)

        user_manager.log_financial_activity(
            session['username'], 'calculation', None, None, 'basic', f'{expression} = {result}')

        return jsonify({
            'result': result,
            'expression': expression
        })

    except Exception as e:
        user_manager.log_security_event(
            session['username'], 'calculator_error', f'Calculator error: {str(e)}', request.remote_addr)
        return jsonify({'error': str(e)}), 400


@app.route('/api/calculator/financial', methods=['POST'])
def financial_calculation():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        calculation_type = data.get('type', '')

        if calculation_type == 'profit_margin':
            revenue = data.get('revenue', 0)
            cost = data.get('cost', 0)
            result = calculator.financial_calculation(
                'profit_margin', revenue, cost)

        elif calculation_type == 'roi':
            investment = data.get('investment', 0)
            gain = data.get('gain', 0)
            result = calculator.financial_calculation('roi', investment, gain)

        elif calculation_type == 'compound_interest':
            principal = data.get('principal', 0)
            rate = data.get('rate', 0)
            time = data.get('time', 0)
            result = calculator.financial_calculation(
                'compound_interest', principal, rate, time)

        elif calculation_type == 'loan_payment':
            principal = data.get('principal', 0)
            rate = data.get('rate', 0)
            months = data.get('months', 0)
            result = calculator.financial_calculation(
                'loan_payment', principal, rate, months)

        else:
            return jsonify({'error': 'نوع محاسبه پشتیبانی نمی‌شود'}), 400

        user_manager.log_financial_activity(
            session['username'], 'financial_calculation', None, None, calculation_type, result)

        return jsonify({'result': result})

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/calculator/history')
def get_calculator_history():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()
        history = db.execute(
            'SELECT * FROM calculator_history ORDER BY created_at DESC LIMIT 20'
        ).fetchall()

        return jsonify({
            'history': [dict(item) for item in history]
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/calculator/clear-history', methods=['POST'])
def clear_calculator_history():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()
        db.execute('DELETE FROM calculator_history')
        db.commit()

        calculator.clear_history()

        user_manager.log_user_action(
            session['username'], 'calculator_history_cleared', 'Calculator history cleared', request.remote_addr)

        return jsonify({'message': 'تاریخچه محاسبات پاک شد'})

    except Exception as e:
        return jsonify({'error': str(e)}), 400

# ==================== TRANSACTIONS ROUTES ====================


@app.route('/api/transactions')
def get_transactions_data():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    db = get_db()

    accounts = db.execute(
        'SELECT * FROM accounts WHERE is_active = 1').fetchall()
    categories = db.execute(
        'SELECT * FROM categories WHERE is_active = 1').fetchall()

    transactions = db.execute('''
        SELECT t.*, 
               fa.name as from_account_name,
               ta.name as to_account_name,
               c.name as category_name
        FROM transactions t
        LEFT JOIN accounts fa ON t.from_account_id = fa.id
        LEFT JOIN accounts ta ON t.to_account_id = ta.id
        LEFT JOIN categories c ON t.category_id = c.id
        ORDER BY t.date DESC
    ''').fetchall()

    return jsonify({
        'accounts': [dict(acc) for acc in accounts],
        'categories': [dict(cat) for cat in categories],
        'transactions': [dict(trans) for trans in transactions]
    })


@app.route('/api/transactions/<int:transaction_id>')
def get_transaction(transaction_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    db = get_db()

    transaction = db.execute('''
        SELECT t.*, 
               fa.name as from_account_name,
               ta.name as to_account_name,
               c.name as category_name
        FROM transactions t
        LEFT JOIN accounts fa ON t.from_account_id = fa.id
        LEFT JOIN accounts ta ON t.to_account_id = ta.id
        LEFT JOIN categories c ON t.category_id = c.id
        WHERE t.id = ?
    ''', (transaction_id,)).fetchone()

    if transaction:
        return jsonify(dict(transaction))
    else:
        return jsonify({'error': 'تراکنش یافت نشد'}), 404


@app.route('/api/accounts')
def get_accounts_data():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    db = get_db()
    accounts = db.execute(
        'SELECT * FROM accounts WHERE is_active = 1 ORDER BY created_at DESC').fetchall()
    return jsonify({'accounts': [dict(acc) for acc in accounts]})


@app.route('/api/categories')
def get_categories_data():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    db = get_db()
    categories = db.execute(
        'SELECT * FROM categories WHERE is_active = 1 ORDER BY created_at DESC').fetchall()
    return jsonify({'categories': [dict(cat) for cat in categories]})


@app.route('/api/accounts', methods=['POST'])
def create_account():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        user_manager.log_financial_activity(session['username'], 'account_created', data.get(
            'initial_balance'), data.get('name'), None, 'New account created')

        db.execute(
            'INSERT INTO accounts (name, account_type, initial_balance, current_balance, color) VALUES (?, ?, ?, ?, ?)',
            (data['name'], data['account_type'], data['initial_balance'],
             data['current_balance'], data['color'])
        )
        db.commit()
        return jsonify({'message': 'حساب ایجاد شد'})
    except Exception as e:
        user_manager.log_security_event(
            session['username'], 'account_creation_error', f'Error creating account: {str(e)}', request.remote_addr)
        return jsonify({'error': str(e)}), 400


@app.route('/api/accounts/<int:account_id>', methods=['PUT'])
def update_account(account_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        user_manager.log_financial_activity(session['username'], 'account_updated', data.get(
            'current_balance'), data.get('name'), None, 'Account updated')

        db.execute(
            'UPDATE accounts SET name = ?, current_balance = ?, color = ? WHERE id = ?',
            (data['name'], data['current_balance'], data['color'], account_id)
        )
        db.commit()
        return jsonify({'message': 'حساب به روز شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/accounts/<int:account_id>', methods=['DELETE'])
def delete_account(account_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()

        # بررسی وجود تراکنش‌های مرتبط
        related_transactions = db.execute(
            'SELECT COUNT(*) FROM transactions WHERE from_account_id = ? OR to_account_id = ?',
            (account_id, account_id)
        ).fetchone()[0]

        if related_transactions > 0:
            return jsonify({'error': 'امکان حذف حساب با تراکنش‌های مرتبط وجود ندارد'}), 400

        user_manager.log_financial_activity(
            session['username'], 'account_deleted', None, None, None, f'Account {account_id} deleted')

        db.execute('DELETE FROM accounts WHERE id = ?', (account_id,))
        db.commit()
        return jsonify({'message': 'حساب حذف شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/categories', methods=['POST'])
def create_category():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        user_manager.log_user_action(
            session['username'], 'category_created', f'Category created: {data.get("name")}', request.remote_addr)

        db.execute(
            'INSERT INTO categories (name, category_type, color, icon) VALUES (?, ?, ?, ?)',
            (data['name'], data['category_type'], data['color'], data['icon'])
        )
        db.commit()
        return jsonify({'message': 'دسته‌بندی ایجاد شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/categories/<int:category_id>', methods=['PUT'])
def update_category(category_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        user_manager.log_user_action(
            session['username'], 'category_updated', f'Category updated: {data.get("name")}', request.remote_addr)

        db.execute(
            'UPDATE categories SET name = ?, category_type = ?, color = ?, icon = ? WHERE id = ?',
            (data['name'], data['category_type'],
             data['color'], data['icon'], category_id)
        )
        db.commit()
        return jsonify({'message': 'دسته‌بندی به روز شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/categories/<int:category_id>', methods=['DELETE'])
def delete_category(category_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()

        # بررسی وجود تراکنش‌های مرتبط
        related_transactions = db.execute(
            'SELECT COUNT(*) FROM transactions WHERE category_id = ?',
            (category_id,)
        ).fetchone()[0]

        if related_transactions > 0:
            return jsonify({'error': 'امکان حذف دسته‌بندی با تراکنش‌های مرتبط وجود ندارد'}), 400

        user_manager.log_user_action(
            session['username'], 'category_deleted', f'Category {category_id} deleted', request.remote_addr)

        db.execute('DELETE FROM categories WHERE id = ?', (category_id,))
        db.commit()
        return jsonify({'message': 'دسته‌بندی حذف شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/transactions', methods=['POST'])
def create_transaction():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        user_manager.log_financial_activity(session['username'], 'transaction_created', data.get(
            'amount'), data.get('from_account_id'), data.get('category_id'), data.get('description'))

        # تعیین نوع تراکنش
        transaction_type = data.get('transaction_type', 'transfer')
        if data['from_account_id'] and not data['to_account_id']:
            transaction_type = 'expense'
        elif data['to_account_id'] and not data['from_account_id']:
            transaction_type = 'income'

        db.execute(
            'INSERT INTO transactions (from_account_id, to_account_id, amount, category_id, description, transaction_type, date) VALUES (?, ?, ?, ?, ?, ?, datetime("now"))',
            (data['from_account_id'], data['to_account_id'], data['amount'],
             data['category_id'], data['description'], transaction_type)
        )

        # به روزرسانی موجودی حساب‌ها
        if data['from_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance - ? WHERE id = ?',
                (data['amount'], data['from_account_id'])
            )

        if data['to_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance + ? WHERE id = ?',
                (data['amount'], data['to_account_id'])
            )

        db.commit()
        return jsonify({'message': 'تراکنش ثبت شد'})
    except Exception as e:
        user_manager.log_security_event(
            session['username'], 'transaction_error', f'Error creating transaction: {str(e)}', request.remote_addr)
        return jsonify({'error': str(e)}), 400


@app.route('/api/transactions/<int:transaction_id>', methods=['PUT'])
def update_transaction(transaction_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        data = request.json
        db = get_db()

        # بازیابی تراکنش قبلی
        old_transaction = db.execute(
            'SELECT * FROM transactions WHERE id = ?',
            (transaction_id,)
        ).fetchone()

        if not old_transaction:
            return jsonify({'error': 'تراکنش یافت نشد'}), 404

        user_manager.log_financial_activity(session['username'], 'transaction_updated', data.get('amount'), data.get(
            'from_account_id'), data.get('category_id'), f'Transaction updated: {data.get("description")}')

        # برگرداندن موجودی حساب‌ها به حالت قبل
        if old_transaction['from_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance + ? WHERE id = ?',
                (old_transaction['amount'], old_transaction['from_account_id'])
            )

        if old_transaction['to_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance - ? WHERE id = ?',
                (old_transaction['amount'], old_transaction['to_account_id'])
            )

        # تعیین نوع تراکنش جدید
        transaction_type = data.get('transaction_type', 'transfer')
        if data['from_account_id'] and not data['to_account_id']:
            transaction_type = 'expense'
        elif data['to_account_id'] and not data['from_account_id']:
            transaction_type = 'income'

        # به روزرسانی تراکنش
        db.execute(
            'UPDATE transactions SET from_account_id = ?, to_account_id = ?, amount = ?, category_id = ?, description = ?, transaction_type = ? WHERE id = ?',
            (data['from_account_id'], data['to_account_id'], data['amount'],
             data['category_id'], data['description'], transaction_type, transaction_id)
        )

        # به روزرسانی موجودی حساب‌ها با مقادیر جدید
        if data['from_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance - ? WHERE id = ?',
                (data['amount'], data['from_account_id'])
            )

        if data['to_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance + ? WHERE id = ?',
                (data['amount'], data['to_account_id'])
            )

        db.commit()
        return jsonify({'message': 'تراکنش به روز شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/transactions/<int:transaction_id>', methods=['DELETE'])
def delete_transaction(transaction_id):
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    try:
        db = get_db()

        # بازیابی تراکنش
        transaction = db.execute(
            'SELECT * FROM transactions WHERE id = ?',
            (transaction_id,)
        ).fetchone()

        if not transaction:
            return jsonify({'error': 'تراکنش یافت نشد'}), 404

        user_manager.log_financial_activity(session['username'], 'transaction_deleted', transaction['amount'],
                                            transaction['from_account_id'], transaction['category_id'], f'Transaction deleted: {transaction["description"]}')

        # برگرداندن موجودی حساب‌ها
        if transaction['from_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance + ? WHERE id = ?',
                (transaction['amount'], transaction['from_account_id'])
            )

        if transaction['to_account_id']:
            db.execute(
                'UPDATE accounts SET current_balance = current_balance - ? WHERE id = ?',
                (transaction['amount'], transaction['to_account_id'])
            )

        # حذف تراکنش
        db.execute('DELETE FROM transactions WHERE id = ?', (transaction_id,))
        db.commit()
        return jsonify({'message': 'تراکنش حذف شد'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/reports')
def get_reports():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    user_manager.log_user_action(
        session['username'], 'reports_access', 'Accessed reports', request.remote_addr)

    db = get_db()

    # بررسی آمار دستی
    manual_income_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'manual_total_income'"
    ).fetchone()

    manual_expense_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'manual_total_expense'"
    ).fetchone()

    if manual_income_setting and manual_income_setting[0]:
        total_income = float(manual_income_setting[0])
    else:
        total_income = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'income'"
        ).fetchone()[0] or 0

    if manual_expense_setting and manual_expense_setting[0]:
        total_expense = float(manual_expense_setting[0])
    else:
        total_expense = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'expense'"
        ).fetchone()[0] or 0

    # گزارش گردش حساب‌ها
    account_flow = db.execute('''
        SELECT a.name, a.current_balance,
               (SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE to_account_id = a.id) as total_income,
               (SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE from_account_id = a.id) as total_expense
        FROM accounts a
        WHERE a.is_active = 1
    ''').fetchall()

    account_flow_html = '<div class="table-container"><table class="table"><thead><tr><th>حساب</th><th>موجودی فعلی</th><th>کل دریافتی</th><th>کل پرداختی</th></tr></thead><tbody>'

    for account in account_flow:
        account_flow_html += f'''
            <tr>
                <td>{account['name']}</td>
                <td>{account['current_balance']:,.0f} ریال</td>
                <td>{account['total_income']:,.0f} ریال</td>
                <td>{account['total_expense']:,.0f} ریال</td>
            </tr>
        '''

    account_flow_html += '</tbody></table></div>'

    return jsonify({
        'total_income': total_income,
        'total_expense': total_expense,
        'labels': ['درآمد', 'هزینه'],
        'account_flow_report': account_flow_html
    })


@app.route('/api/analysis')
def get_analysis():
    if 'username' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    user_manager.log_user_action(
        session['username'], 'analysis_access', 'Accessed financial analysis', request.remote_addr)

    db = get_db()

    # تحلیل ساده مالی
    manual_income_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'manual_total_income'"
    ).fetchone()

    manual_expense_setting = db.execute(
        "SELECT value FROM settings WHERE key = 'manual_total_expense'"
    ).fetchone()

    if manual_income_setting and manual_income_setting[0]:
        total_income = float(manual_income_setting[0])
    else:
        total_income = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'income'"
        ).fetchone()[0] or 0

    if manual_expense_setting and manual_expense_setting[0]:
        total_expense = float(manual_expense_setting[0])
    else:
        total_expense = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE transaction_type = 'expense'"
        ).fetchone()[0] or 0

    profit_margin = (total_income - total_expense) / \
        total_income * 100 if total_income > 0 else 0

    # تولید توصیه‌های مالی
    recommendations = []

    if profit_margin < 10:
        recommendations.append(
            'حاشیه سود شما پایین است. راه‌هایی برای کاهش هزینه‌ها یا افزایش درآمد بررسی کنید.')
    elif profit_margin > 30:
        recommendations.append(
            'حاشیه سود عالی! می‌توانید بخشی از سود را سرمایه‌گذاری کنید.')
    else:
        recommendations.append(
            'حاشیه سود مناسب است. برای بهبود بیشتر، هزینه‌های غیرضروری را کاهش دهید.')

    if total_expense > total_income * 0.7:
        recommendations.append(
            'هزینه‌های شما نسبت به درآمد بالا است. هزینه‌های غیرضروری را کاهش دهید.')

    # بررسی سلامت مالی
    if profit_margin > 25:
        financial_health = 'عالی'
    elif profit_margin > 15:
        financial_health = 'خوب'
    else:
        financial_health = 'نیاز به بهبود'

    analysis = {
        'total_income': total_income,
        'total_expense': total_expense,
        'net_profit': total_income - total_expense,
        'profit_margin': round(profit_margin, 2),
        'financial_health': financial_health,
        'recommendations': recommendations
    }

    return jsonify(analysis)


if __name__ == '__main__':
    with app.app_context():
        init_db()

    print("🚀 سیستم حسابداری پیشرفته یکپارچه با قابلیت کاربران راه‌اندازی شد")
    print("🌐 آدرس: http://localhost:5000")
    print("👤 سیستم احراز هویت و مدیریت کاربران اضافه شد")
    print("📝 سیستم لاگ‌گیری کامل کاربران اضافه شد")
    print("📁 پوشه user_data برای ذخیره اطلاعات کاربران ایجاد شد")
    print("📊 فایل‌های CSV برای ثبت فعالیت‌های کاربران ایجاد شد")
    print("✅ تمام قابلیت‌های درخواستی اضافه شدند")
    print("🧮 ماشین حساب هوشمند با محاسبات مالی تخصصی")
    print("🤖 تحلیل هوش مصنوعی نمودارها و پیش‌بینی سود/ضرر")
    print("💰 قابلیت ویرایش موجودی کل، درآمد، هزینه و سود خالص")
    print("🎯 قابلیت تعیین موجودی هدف")
    print("⚡ تراکنش سریع در داشبورد")
    print("🔄 مدیریت کامل حساب‌ها و دسته‌بندی‌ها")
    print("📝 مدیریت کامل تراکنش‌ها")
    print("🎨 طراحی مدرن و کاملاً واکنش‌گرا")
    print("📊 نمودارهای تعاملی و گزارش‌گیری پیشرفته")
    print("🔧 مدیریت کامل تنظیمات سیستم")
    print("📈 تحلیل هوشمند مالی با توصیه‌های شخصی")
    print("🔐 سیستم امنیتی با احراز هویت کاربران")
    print("📋 سیستم لاگ‌گیری کامل تمام فعالیت‌ها")

    if __name__ == '__main__':
        port = int(os.environ.get("PORT", 5000))
    with app.app_context():
        init_db()
    app.run(host='0.0.0.0', port=port, debug=False)
