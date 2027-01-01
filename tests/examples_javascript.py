"""JavaScript, TypeScript and React code that should be reported, and similar code that should not."""

RISKY = {
    'unsafe-compare': [
        "const s = crypto.createHmac('sha256', k).update(b).digest('hex'); if (s !== req.headers['x-sig']) f()",
        "import crypto from 'crypto'; const ok = `sha256=${crypto.createHmac('sha256', k).update(b).digest('hex')}` === sig",
    ],
    'mass-assignment': [
        'await User.create(req.body)',
        'const { body } = req; User.create(body)',
        'User.findByIdAndUpdate(id, req.body, { new: true })',
        'Object.assign(user, req.body)',
    ],
    "sql-injection": [
        "db.query('SELECT * FROM a WHERE b = ' + req.query.b)",
        'const {id} = req.params; await pool.query(`SELECT * FROM a WHERE id = ${id}`)',
        ("app.get('/', async (req, res) => {\n"
         ' const id = req.body.id\n'
         " const r = await client.query('DELETE FROM a WHERE id=' + id)\n"
         '})'),
        ("class A { async f(req: Request) { let q = 'SELECT 1'; q += req.query['x']; "
         'this.db.execute(q) } }'),
        'prisma.$queryRawUnsafe(`SELECT ${req.query.a}`)',
    ],
    "code-injection": [
        'eval(req.query.code)',
        "new Function('a', req.body.code)()",
        'vm.runInNewContext(req.body.x)',
    ],
    "command-injection": [
        "const { exec } = require('child_process'); exec('ping ' + req.query.host, cb)",
        "import * as cp from 'node:child_process'\ncp.execSync(`ls ${req.query.d}`)",
        "import {spawn} from 'child_process'; spawn('sh', ['-c', req.query.a])",
        "const {spawn}=require('child_process'); spawn('ls', [req.query.a], {shell: true})",
        ("const run = util.promisify(require('child_process').exec); await run('a ' + "
         'req.body.x)'),
    ],
    "path-traversal": [
        "const fs = require('fs'); fs.readFile(path.join(__dirname, req.params.name), cb)",
        'res.sendFile(path.join(base, req.query.f))',
        "import {promises as fs} from 'fs'; await fs.readFile('/a/' + req.query.f)",
    ],
    "ssrf": [
        'const r = await fetch(req.query.url)',
        'axios.get(`https://${req.query.host}/x`)',
        "axios({method: 'get', url: req.body.url})",
    ],
    "xss": [
        "let v = req.query.a; if (b) { v = escapeHtml(v) } res.send('<p>' + v)",
        "var $p = $('#a'); $p.append('<a>' + location.hash)",
        "res.send(`<a href=\"${escapeHtml(req.query.u)}\">x</a>`)",
        'el.innerHTML = location.hash.slice(1)',
        "res.send('<h1>' + req.query.name + '</h1>')",
        'res.send(`Hello ${req.query.name}`)',
        "const p = new URLSearchParams(window.location.search); document.write(p.get('q'))",
        ('function A() { const [params] = useSearchParams(); return <div '
         "dangerouslySetInnerHTML={{__html: params.get('q')}} /> }"),
        ("const A = () => { const {url} = useParams(); return <p>it's <a "
         'href={url}>x</a></p> }'),
        "$('#a').html(location.search.substr(3))",
    ],
    "tls-check-disabled": [
        'new https.Agent({ rejectUnauthorized: false })',
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'",
        "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0",
    ],
    "weak-password-hash": [
        "const h = crypto.createHash('sha256').update(password).digest('hex')",
        "import {createHash} from 'crypto'; createHash('md5').update(user.password + salt)",
    ],
    "open-redirect": [
        'res.redirect(req.query.next)',
        ("const next = new URLSearchParams(location.search).get('next'); "
         'window.location.href = next'),
        "window.location = new URL(location.href).searchParams.get('to')",
    ],
    "weak-random": [
        'const token = Math.random().toString(36).substring(2)',
        'function generateToken() { return Math.random().toString(36) }',
        'const a = { sessionId: Math.random() }',
    ],
    "unescaped-html": [
        'const A = ({post}) => <div dangerouslySetInnerHTML={{ __html: post.body }} />',
    ],
    "eval": [
        'eval(code)',
    ],
    "regex-injection": [
        "const re = new RegExp(req.query.a, 'i')",
        "text.match(RegExp('^' + req.body.a))",
    ],
    "template-injection": [
        'res.send(ejs.render(req.body.template, data))',
        'const t = Handlebars.compile(req.query.t)',
        'pug.render(`p ${req.query.a}`)',
    ],
    "xpath-injection": [
        'xpath.select("//user[name=\'" + req.query.n + "\']", doc)',
    ],
    "jwt-not-verified": [
        'const user = jwt.decode(req.headers.authorization)',
        "jwt.verify(token, key, { algorithms: ['HS256', 'none'] })",
    ],
    "cors-any-site": [
        "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)",
        "res.header('Access-Control-Allow-Origin', req.get('Origin'))",
        'app.use(cors({ origin: true, credentials: true }))',
    ],
    "weak-encryption": [
        "crypto.createCipheriv('des3', key, iv)",
        ("const crypto = require('crypto');"
         " crypto.createCipheriv('des-ede3-cbc', key, iv)"),
        "import crypto from 'crypto'; crypto.createCipheriv('aes-256-ecb', key, null)",
        "crypto.createCipher('aes-256-cbc', key)",
        'CryptoJS.DES.encrypt(a, key)',
        'CryptoJS.AES.encrypt(a, key, { mode: CryptoJS.mode.ECB })',
    ],
    "nosql-injection": [
        "const {name, password} = req.body; User.findOne({name, password})",
        'User.findOne({ name: req.body.name, password: req.body.password })',
        "db.collection('a').deleteMany({ b: req.query.b })",
        "User.find({ $where: 'this.a == ' + req.query.a })",
    ],
    "old-tls": [
        "tls.connect({ minVersion: 'TLSv1' })",
        "https.createServer({ secureProtocol: 'TLSv1_method' })",
    ],
    "insecure-cookie": [
        "res.cookie('session', id, { httpOnly: false })",
    ],
    "xxe": [
        'libxmljs.parseXml(text, { noent: true })',
    ],
    "electron-unsafe-window": [
        'new BrowserWindow({ webPreferences: { nodeIntegration: true } })',
        'new BrowserWindow({ webPreferences: { contextIsolation: false } })',
    ],
}

SAFE = [
    "let v = req.query.a; if (v != 's') { v = escapeHtml(v); res.send('<p>' + v) }",
    "var $p = $('#a'); $p.append($('<a></a>').text(location.hash)[0])",
    "a;" * 4000 + "eval(x)",  # the output of a build tool
    'const re = new RegExp(escapeRegExp(req.query.a))',
    "new RegExp('^a+$').test(req.query.a)",
    'ejs.render(template, { name: req.query.a })',
    "jwt.verify(token, key, { algorithms: ['HS256'] })",
    'decoder.decode(req.body)',
    "res.setHeader('Access-Control-Allow-Origin', '*')",
    ('const o = req.headers.origin; if (ALLOWED.includes(o)) {'
         " res.setHeader('Access-Control-Allow-Origin', o) }"),
    "app.use(cors({ origin: 'https://example.com', credentials: true }))",
    'app.use(cors({ origin: true }))',
    "crypto.createCipheriv('aes-256-gcm', key, iv)",
    'CryptoJS.AES.encrypt(a, key)',
    'User.findOne({ name: String(req.body.name) })',
    'User.findOne({ _id: req.params.id })',
    'User.findOne({ name: name })',
    'items.find((i) => i.id === req.body.id)',
    "tls.connect({ minVersion: 'TLSv1.2' })",
    "res.cookie('session', id, { httpOnly: true })",
    ('new BrowserWindow({ webPreferences: { nodeIntegration: false,'
         ' contextIsolation: true } })'),
    "const u = new URL(location.href); u.searchParams.set('a', '1'); location.assign(u.href)",
    "res.send(`<p title=\"${escapeHtml(req.query.u)}\">x</p>`)",
    "db.query('SELECT * FROM a WHERE b = ' + mysql.escape(req.query.b))",
    "res.download(req.params.file, { root: folder })",
    "db.query('SELECT * FROM a WHERE b = ?', [req.query.b])",
    "const id = Number(req.query.id); db.query('SELECT ' + id)",
    'const id = parseInt(req.query.id, 10)\ndb.query(`SELECT ${id}`)',
    'const id = +req.query.id; db.query(`SELECT ${id}`)',
    'sql`SELECT * FROM a WHERE b = ${req.query.b}`',
    'prisma.$queryRaw`SELECT ${req.query.a}`',
    '/ab+/.exec(req.query.x)',
    "// eval(req.query.a)\n/* eval(req.query.a) */ const a = 'eval(req.query.a)'",
    'const re = /[\'"]/; const x = \'a\'',
    "execFile('ls', [req.query.d])",
    "const {spawn}=require('child_process'); spawn('ls', [req.query.a])",
    'fs.readFile(path.basename(req.query.f))',
    'res.sendFile(req.params.f, { root: dir })',
    "fetch('/api/users/' + req.query.id)",
    "fetch('https://api.example.com/' + req.query.id)",
    'res.send(req.body)',
    'res.json(req.query)',
    "res.send('ok')",
    'el.textContent = location.hash',
    'el.innerHTML = DOMPurify.sanitize(html)',
    'const A = () => { const {id} = useParams(); return <p title={id}>{id}</p> }',
    'const A = () => <a href={`/users/${useParams().id}`}>x</a>',
    'new https.Agent({ rejectUnauthorized: true })',
    'bcrypt.hash(password, 10)',
    "crypto.createHash('sha256').update(fileContent)",
    "res.redirect('/users/' + req.params.id)",
    "location.href = '/a?b=' + location.search",
    "const token = crypto.randomBytes(32).toString('hex'); const color = Math.random()",
    'const A = () => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(x) }} />',
    "const A = () => <style dangerouslySetInnerHTML={{ __html: 'a{}' }} />",
    'model.eval(x)',
    "const a = req.query.sort === 'x' ? 'x' : 'y'; db.query('SELECT ' + a)",
    "function a(){const id = req.query.id} function b(id){db.query('SELECT '+id)}",
    "eval('1+1')",
    'fetch(location.href)',
    'const rnd = Math.random(); if (rnd > 0.5) token = old',
    "const s = crypto.createHmac('sha256', k).update(b).digest(); crypto.timingSafeEqual(s, Buffer.from(req.headers.sig))",
    "const s = crypto.createHmac('sha256', k).update(b).digest('hex'); if (s === undefined) f()",
    'User.create({ name: req.body.name })',
    'const { name } = req.body; User.create({ name })',
    'service.create(req.body)',
    'Object.assign({}, defaults)',
]
