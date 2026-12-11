# Smart Task Manager V2

## Setup
```
pip install -r requirements.txt
python init_db.py
python app.py
```

## Environment Variables
| Variable        | Description                       |
|-----------------|-----------------------------------|
| SECRET_KEY      | Flask secret key (required in prod)|
| MAIL_SERVER     | SMTP server (default: smtp.gmail.com)|
| MAIL_PORT       | SMTP port (default: 587)          |
| MAIL_USERNAME   | Your email address                |
| MAIL_PASSWORD   | Your email app password           |
| FLASK_DEBUG     | Set to "true" for dev mode        |

## Features
- ✅ User auth with bcrypt
- ✅ CSRF protection (Flask-WTF)
- ✅ Role system: admin / member
- ✅ Real user assignment (not free-text)
- ✅ Search & filter tasks by keyword, status, priority
- ✅ Pagination (8 tasks per page)
- ✅ Overdue email notifications (admin triggers via dashboard)
- ✅ Profile page to set email
- ✅ Admin user management panel
- ✅ Dark mode, Focus Mode, Dashboard charts
