# Step 0b: how many entries the engine password DB of the TEST profile has, per site.
# Passwords are never read or decrypted; the login is compared, not printed. ASCII output only
# (the CI console code page cannot print Cyrillic).
import os, shutil, sqlite3, sys, tempfile
db, expect_user = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else '')
if not os.path.exists(db):
    print('pwdb: no database'); sys.exit(0)
tmp = os.path.join(tempfile.mkdtemp(), 'ld')
shutil.copy(db, tmp)
rows = sqlite3.connect(tmp).execute('SELECT origin_url, username_value FROM logins').fetchall()
print(f'pwdb: entries {len(rows)}')
for origin, user in rows:
    print(f'pwdb: {origin} login-match={user == expect_user}')
