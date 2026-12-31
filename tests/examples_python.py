"""Python code that should be reported, and similar code that should not."""

RISKY = {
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
}

SAFE = [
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
]
