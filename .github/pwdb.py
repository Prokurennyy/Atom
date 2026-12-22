# Шаг 0b: сколько записей в базе паролей движка ТЕСТОВОГО профиля, по сайтам.
# Пароли не читаются и не расшифровываются; логин сравнивается с ожидаемым, сам не печатается.
import os, shutil, sqlite3, sys, tempfile
db, expect_user = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else '')
if not os.path.exists(db):
    print('pwdb: базы нет'); sys.exit(0)
tmp = os.path.join(tempfile.mkdtemp(), 'ld')
shutil.copy(db, tmp)
rows = sqlite3.connect(tmp).execute('SELECT origin_url, username_value FROM logins').fetchall()
print(f'pwdb: записей {len(rows)}')
for origin, user in rows:
    print(f'pwdb: {origin} логин-совпал={user == expect_user}')
