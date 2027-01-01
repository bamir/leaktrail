"""Python code that should be reported, and similar code that should not."""

RISKY = {
    'unsafe-compare': [
        "import hmac\nif hmac.new(k, request.data, 'sha256').hexdigest() == request.headers['X-Sig']: pass",
        "import hmac\nsig = 'sha256=' + hmac.new(k, b, h).hexdigest()\nif received != sig: pass",
        'import hmac, base64\na = hmac.new(k, b, h)\nok = base64.b64encode(a.digest()).decode() == received',
    ],
    "sql-injection": [
        "cursor.execute('SELECT * FROM a WHERE b = ' + request.args['b'])",
        ('q = f"SELECT * FROM a WHERE b = \'{request.GET.get(\'b\')}\'"\n'
         'conn.cursor().execute(q)'),
        "cur.execute('SELECT * FROM a WHERE b = %s' % request.form['b'])",
        "cur.execute('SELECT {}'.format(request.args.get('a')))",
        "User.objects.raw('SELECT ' + request.POST['a'])",
        ('def f(self):\n'
         "    x = self.request.GET['a']\n"
         '    if x:\n'
         '        x = x.strip()\n'
         '    with connection.cursor() as c:\n'
         "        c.execute(f'SELECT {x}')"),
        ("@app.get('/a')\n"
         'def f(q: str, db = Depends(get)):\n'
         "    db.execute(text(f'SELECT {q}'))"),
        ("ids = ','.join(i for i in request.args.getlist('a'))\n"
         "db.execute(f'SELECT * FROM a WHERE b IN ({ids})')"),
    ],
    "code-injection": [
        "def a():\n    global x\n    x = request.args['a']\ndef b():\n    eval(x)",
        "eval(request.args['a'])",
        'exec(request.data)',
    ],
    "command-injection": [
        "import os\nos.system('ping ' + request.args['h'])",
        'from subprocess import run\nrun(f\'ls {request.args["d"]}\', shell=True)',
        "import subprocess as sp\nsp.Popen(['sh', '-c', request.form['x']])",
    ],
    "template-injection": [
        ('from flask import Flask, request, redirect, render_template_string, send_file, '
         'escape\n'
         "render_template_string('<p>' + request.args['a'] + '</p>')"),
    ],
    "unsafe-deserialization": [
        "import pickle, base64\npickle.loads(base64.b64decode(request.cookies['a']))",
        'import yaml\nyaml.load(request.data)',
    ],
    "path-traversal": [
        "open('/files/' + request.args['f'])",
        "with open(os.path.join(base, request.args['f'])) as f:\n    pass",
        ('from flask import Flask, request, redirect, render_template_string, send_file, '
         'escape\n'
         "send_file(request.args['p'])"),
        "from pathlib import Path\n(Path('/a') / request.args['f']).read_text()",
        "f = request.files['f']\nf.save(os.path.join(d, f.filename))",
    ],
    "ssrf": [
        "import requests\nrequests.get(request.args['u'])",
        'import urllib.request\nurllib.request.urlopen(f"http://{request.args[\'h\']}/")',
    ],
    "xss": [
        "v = request.args['a']\nif b:\n    v = escape(v)\nHttpResponse('<p>' + v)",
        ('from flask import Flask, request, redirect, render_template_string, send_file, '
         'escape\n'
         "@app.route('/')\n"
         'def a():\n'
         "    return '<h1>' + request.args['a'] + '</h1>'"),
        ('from flask import Flask, request, redirect, render_template_string, send_file, '
         'escape\n'
         "@app.route('/<name>')\n"
         'def a(name):\n'
         "    return f'<h1>{name}</h1>'"),
        ('from django.http import HttpResponse\n'
         'def a(request):\n'
         "    return HttpResponse('Hi ' + request.GET['a'])"),
        "mark_safe(request.GET['a'])",
        # Escaping does not help in a link, a script or an attribute without quotes.
        "from markupsafe import escape\n"
        "HttpResponse('<a href=\"' + escape(request.GET['a']) + '\">x</a>')",
        "from html import escape\n"
        "HttpResponse(f'<script>var a = {escape(request.GET[\"a\"])}</script>')",
    ],
    "tls-check-disabled": [
        'requests.get(u, verify=False)',
        'ssl._create_default_https_context = ssl._create_unverified_context',
        'ctx.verify_mode = ssl.CERT_NONE',
        's.verify = False',
    ],
    "weak-password-hash": [
        'import hashlib\nhashlib.md5(password.encode()).hexdigest()',
        "from hashlib import sha256\nh = sha256(user.password.encode('utf-8'))",
    ],
    "open-redirect": [
        ('from flask import Flask, request, redirect, render_template_string, send_file, '
         'escape\n'
         "redirect(request.args.get('next'))"),
        "HttpResponseRedirect(request.GET['next'])",
    ],
    "weak-random": [
        "import random\ntoken = ''.join(random.choice(chars) for _ in range(20))",
        ('import random\n'
         'def generate_password():\n'
         "    return ''.join(random.choices(chars, k=8))"),
    ],
    "debug-mode": [
        "app.run(host='0.0.0.0', debug=True)",
    ],
    "eval": [
        'eval(expr)',
        "exec(compile(source, f, 'exec'), g)",
    ],
    "regex-injection": [
        "re.search(request.args['a'], text)",
        "pattern = re.compile('^' + request.GET['a'])",
    ],
    "ldap-injection": [
        "conn.search_s(base, ldap.SCOPE_SUBTREE, '(uid=' + request.form['u'] + ')')",
        'ldap_conn.search(\'dc=a\', f"(uid={request.args[\'u\']})")',
        "conn.search(search_base=b, search_filter='(uid=%s)' % request.form['u'])",
    ],
    "xpath-injection": [
        'tree.xpath("//user[name=\'" + request.args[\'n\'] + "\']")',
    ],
    "cors-any-site": [
        ("response.headers['Access-Control-Allow-Origin'] ="
         " request.headers.get('Origin')"),
        ("origin = request.headers['Origin']\n"
         "resp.headers.add('Access-Control-Allow-Origin', origin)"),
    ],
    "weak-encryption": [
        'c = DES.new(key, DES.MODE_CBC, iv)',
        'c = AES.new(key, AES.MODE_ECB)',
        'c = Cipher(algorithms.AES(key), modes.ECB())',
        'c = ARC4.new(key)',
    ],
    "unsafe-archive": [
        'import tarfile\ntarfile.open(path).extractall(folder)',
        'import tarfile\nwith tarfile.open(path) as t:\n    t.extractall(folder)',
    ],
    "ssh-host-unchecked": [
        'client.set_missing_host_key_policy(paramiko.AutoAddPolicy())',
    ],
    "old-tls": [
        'ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)',
        'ctx.minimum_version = ssl.TLSVersion.TLSv1',
    ],
    "csrf-disabled": [
        ('from django.views.decorators.csrf import csrf_exempt\n'
         '@csrf_exempt\n'
         'def a(request):\n'
         '    pass'),
    ],
    "jwt-not-verified": [
        "jwt.decode(token, options={'verify_signature': False})",
        'jwt.decode(token, key, verify=False)',
    ],
    "xxe": [
        'parser = etree.XMLParser(resolve_entities=True)',
    ],
    "insecure-cookie": [
        "response.set_cookie('session', value, httponly=False)",
        'SESSION_COOKIE_HTTPONLY = False',
    ],
}

SAFE = [
    "v = request.args['a']\nif v:\n    v = escape(v)\n    HttpResponse('<p>' + v)",
    "re.search(re.escape(request.args['a']), text)",
    "re.search('^a+$', request.args['a'])",
    ("conn.search_s(base, 2, '(uid=' +"
         " escape_filter_chars(request.form['u']) + ')')"),
    "Book.search(q, request.args['a'])",
    "tree.xpath('//user[@id=$id]', id=request.args['i'])",
    "response.headers['Access-Control-Allow-Origin'] = '*'",
    ("origin = request.headers.get('Origin')\n"
         'if origin in ALLOWED:\n'
         "    response.headers['Access-Control-Allow-Origin'] = origin"),
    "response.headers['X-Name'] = request.headers.get('Origin')",
    'c = AES.new(key, AES.MODE_GCM)',
    'c = Cipher(algorithms.AES(key), modes.GCM(iv))',
    ('import tarfile\n'
         'with tarfile.open(path) as t:\n'
         "    t.extractall(folder, filter='data')"),
    'client.set_missing_host_key_policy(paramiko.RejectPolicy())',
    'ctx.minimum_version = ssl.TLSVersion.TLSv1_2',
    'from django.views.decorators.csrf import csrf_exempt',
    "jwt.decode(token, key, algorithms=['HS256'])",
    'jwt.decode(token, key, verify=True)',
    'parser = etree.XMLParser(resolve_entities=False)',
    "response.set_cookie('session', value, httponly=True, secure=True)",
    "HttpResponse('<p title=\"' + escape(request.GET['a']) + '\">x</p>')",
    "HttpResponse('<a href=\"/a?b=' + escape(request.GET['a']) + '\">x</a>')",
    "cur.execute('SELECT * FROM a WHERE b = %s', (request.args['b'],))",
    'cur.execute(f\'SELECT {int(request.args["b"])}\')',
    "ast.literal_eval(request.args['a'])",
    'model.eval()',
    "'''\neval(request.args['a'])\n'''",
    "# eval(request.args['a'])",
    "import subprocess\nsubprocess.run(['ls', request.args['d']])",
    "import subprocess\nsubprocess.run('ls ' + shlex.quote(request.args['d']), shell=True)",
    ('import yaml\n'
     'yaml.safe_load(request.data)\n'
     'yaml.load(request.data, Loader=yaml.SafeLoader)'),
    "open(os.path.join(d, secure_filename(request.args['f'])))",
    "requests.get('https://api.example.com/' + request.args['q'])",
    ('from flask import Flask, request, redirect, render_template_string, send_file, '
     'escape\n'
     "@app.route('/<int:a>')\n"
     'def f(a):\n'
     "    return f'<b>{a}</b>'"),
    ('from flask import Flask, request, redirect, render_template_string, send_file, '
     'escape\n'
     "@app.route('/')\n"
     'def f():\n'
     "    return '<b>' + escape(request.args['a']) + '</b>'"),
    'requests.get(u, verify=True)',
    'hashlib.md5(data).hexdigest()',
    'hashlib.scrypt(password.encode(), salt=s)',
    ('from flask import Flask, request, redirect, render_template_string, send_file, '
     'escape\n'
     "redirect(url_for('a', next=request.args['next']))"),
    'import secrets\ntoken = secrets.token_hex(16)',
    'import random\nrandom.shuffle(cards)\ncolor = random.choice(colors)',
    'import numpy as np\ntoken = np.random.choice(vocab)',
    'app.run(debug=False)',
    "@app.get('/a/{i}')\ndef f(i: int):\n    db.execute(f'SELECT {i}')",
    "x = 'a' if request.args['a'] == 'b' else 'c'\ncur.execute('SELECT ' + x)",
    "def a():\n    x = request.args['a']\ndef b(x):\n    cur.execute('SELECT ' + x)",
    "eval('1 + 1')",
    "HttpResponse(request.body, content_type='application/json')",
    "x = {'a': 1, 'b': 2}\nif x: y = f'{x!r:>{10}} {{request}}'",
    "import hmac\nhmac.compare_digest(hmac.new(k, b, h).hexdigest(), request.headers['X-Sig'])",
    'import hmac\nif hmac.compare_digest(hmac.new(k, b, h).hexdigest(), a) == True: pass',
    "import hmac\na = hmac.new(k, b, h).hexdigest()\nif a == '' or a == None or len(a) == n: pass",
    "import hmac\na = hmac.new(k, b, h).hexdigest()\nif '' == a or c and None != a: pass",
    'import hmac\na = hmac.new(k, b, h).digest()\nc = hmac.new(k, d, h).digest()\nif a == c: pass',
    'import hashlib\nif hashlib.sha256(b).hexdigest() == expected: pass',
    'DEBUG = True',
]
