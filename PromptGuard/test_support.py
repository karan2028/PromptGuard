"""Test-only helpers for isolated accounts and CSRF-protected forms."""
import os
import tempfile
import app as module

PASSWORD = 'testing-strong-password-123'
BASE = 'http://127.0.0.1:5000'

def setup_db(test):
    test.temp_dir = tempfile.TemporaryDirectory()
    test.addCleanup(test.temp_dir.cleanup)
    module.app.config['USER_DATABASE'] = os.path.join(test.temp_dir.name, 'users.sqlite3')
    module.states.clear(); module.rate.clear(); module.auth_rate.clear()

def form(client, path, **values):
    client.get(path, base_url=BASE)
    with client.session_transaction(base_url=BASE) as session:
        token = session['auth_csrf']
    return client.post(path, data={'csrf_token':token, **values}, base_url=BASE)

def register(client, username='tester', password=PASSWORD):
    return form(client, '/register', username=username, password=password, confirm_password=password)

def login(client, username='tester', password=PASSWORD):
    return form(client, '/login', username=username, password=password)
