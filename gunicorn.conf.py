import gunicorn
gunicorn.SERVER_SOFTWARE = 'AppServer'
bind = '0.0.0.0:5000'
workers = 2
