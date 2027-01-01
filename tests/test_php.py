"""Each risky pattern has examples that should match and similar ones that should not."""

import time

import pytest

from leaktrail.detectors.code.language import TooDeep
from leaktrail.detectors.php import PHP

RISKY = {
    "php-unsafe-compare": [
        "if (hash_hmac('sha256', $b, $k) == $_SERVER['HTTP_X_SIG']) { f(); }",
        "$s = base64_encode(hash_hmac('sha256', $b, $k, true)); if ($received !== $s) { die(); }",
        "$s = 'sha256=' . hash_hmac('sha256', $b, $k); return $s === $received;",
    ],
    "php-mass-assignment": [
        "Post::create($request->all());",
        "$data = $request->all(); $post->update($data);",
        "$user->fill(request()->all())->save();",
    ],
    "php-unsafe-upload": [
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . basename($_FILES['f']['name']));",
        "$n = time() . sanitize_file_name($_FILES['f']['name']); move_uploaded_file($t, $n);",
    ],
    "php-debug-mode": [
        "define('WP_DEBUG', true);",
        "ini_set('display_errors', 1);",
        "ini_set('display_errors', 'On');",
    ],
    "php-sql-injection": [
        'mysqli_query($db, "SELECT * FROM users WHERE id = $_GET[id]");',
        "$id = $_GET['id'];\n$pdo->query('SELECT * FROM users WHERE id = ' . $id);",
        '$sql = "DELETE FROM a WHERE b = \'{$_POST["b"]}\'"; $this->x->exec($sql);',
        "$q = 'SELECT 1'; $q .= ' WHERE a = ' . trim($_COOKIE['a']); $db->query($q);",
        "$q = <<<SQL\n  SELECT * FROM a WHERE b = {$_GET['b']}\n  SQL;\n$x->query($q);",
        "DB::select(\"select * from a where b = '\" . $request->input('b') . \"'\");",
        "User::whereRaw('a = ' . request('a'))->get();",
        "$wpdb->get_results(sprintf(\"SELECT * FROM a WHERE b = '%s'\", $_GET['b']));",
        "foreach ($_POST as $k => $v) { $db->query(\"UPDATE a SET $k = 1\"); }",
        "$f = function () use ($x) { $db->query('SELECT ' . $_GET['a']); };",
        "$this->id = $_GET['id']; $db->query('SELECT ' . $this->id);",
        "[$a, $b] = explode(',', $_GET['a']); $db->query('SELECT ' . $b);",
        "$id = $_GET['id']; if ($x) { $id = 1; } $db->query('SELECT ' . $id);",
        "$id = $_GET['id']; if ($x) $id = 1; $db->query('SELECT ' . $id);",
        "$db->query('SELECT ' . ($_GET['a'] ?? 'b'));",
    "foreach ($_POST as $a) { if ($x) { $a = 1; } $db->query('SELECT ' . $a); }",
        "$db->query('SELECT ' . htmlspecialchars($_GET['a']));",
        "$db->query('SELECT ' . $request->query->get('a'));",
        "$id = mysqli_real_escape_string($c, $_GET['id']); $db->query('SELECT 1 WHERE id = ' . $id);",
        "$id = $c->real_escape_string($_GET['id']); $c->query(\"SELECT 1 WHERE a = 'b' AND id = $id\");",
        "$db->query(sprintf(\"SELECT 1 WHERE a = '%s' AND b = %s\", 1, esc_sql($_GET['b'])));",
    "$a = urldecode(urlencode($_GET['a'])); $db->query(\"SELECT * FROM b WHERE a = '$a'\");",
    "pg_query($c, \"SELECT 1 WHERE a = '\" . pg_escape_identifier($_GET['a']) . \"'\");",
    "$a = pg_escape_identifier($_GET['a']); pg_query($c, \"SELECT 1 WHERE a = '$a'\");",
    ],
    "php-code-injection": [
        "eval($_POST['code']);",
        "$f = $_GET['f']; $f();",
        "$_GET['f']('x');",
        "call_user_func($_GET['f'], 1);",
    ],
    "php-command-injection": [
        "system('ping ' . $_GET['host']);",
        "$out = `ls {$_GET['dir']}`;",
        "$h = trim($_POST['h']);\nexec(\"ping $h\", $out);",
    ],
    "php-file-inclusion": [
        "include $_GET['page'] . '.php';",
        "require_once('pages/' . $_REQUEST['page']);",
        "if (isset($_GET['p'])) include($_GET['p']);",
    ],
    "php-unsafe-unserialize": [
        "$a = unserialize($_COOKIE['a']);",
        "$a = unserialize(base64_decode($_COOKIE['a']), ['allowed_classes' => true]);",
    ],
    "php-path-traversal": [
        "readfile('files/' . $_GET['name']);",
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
        "$f = $_FILES['f']; move_uploaded_file($f['tmp_name'], \"up/{$f['name']}\");",
        "$a = json_decode(file_get_contents('php://input')); unlink($a->name);",
    ],
    "php-ssrf": [
        "$c = curl_init($_GET['url']);",
        "curl_init('http://' . filter_var($_GET['ip'], FILTER_VALIDATE_IP));",
    "curl_setopt($c, CURLOPT_URL, 'https://' . $_GET['host']);",
        "curl_setopt_array($c, [CURLOPT_POST => 1, CURLOPT_URL => $_POST['u']]);",
    ],
    "php-xss": [
        # A value cleaned inside a block is still dangerous after it.
        "$v = $_GET['a']; if ($b) { $v = esc_attr($v); } echo \"<b>$v</b>\";",
        "$v = $_GET['a']; if ($b) { if ($c) { $v = 'x'; } $v = 'y'; } echo \"<b>$v</b>\";",
        "$v = 'x'; if ($b) { $v = $_GET['a']; } echo \"<b>$v</b>\";",
        "$a = array_map('trim', $_POST['a']); foreach ($a as $b) { echo '<b>' . $b; }",
        "function a() { header('Content-Type: text/plain'); } function b() { echo $_GET['a']; }",
        "?><a href=\"<?= htmlspecialchars($_GET['u']) ?>\"><?php",
        "echo '<a class=\"b\" href=\"' . htmlspecialchars($_GET['u']) . '\">';",
        "echo \"<a href='\" . esc_attr($_GET['u']) . \"'>\";",
        "echo json_encode($_GET);",
        "?><p><?= json_encode($_GET['q']) ?></p><?php",
        "$q = $_GET['q']; function a() { global $p, $q; echo $q; }",
        "$q = $_GET['q']; $f = function () use ($p, &$q) { echo $q; };",
        "$q = $_GET['q']; $f = fn() => print($q);",
        "$q = $_GET['q']; $f = function () use ($q) { return function () use ($q) { echo $q; }; };",
        "echo $_GET['q'];",
        "echo 'a', $_GET['q'];",
        "echo htmlspecialchars_decode(htmlspecialchars($_GET['q']));",
        "echo filter_var($_GET['q'], FILTER_DEFAULT, FILTER_FLAG_STRIP_LOW);",
        "?><p><?= $_GET['q'] ?></p><?php",
        "print('Hello ' . strtoupper($_GET['q']));",
        "echo \"Hello {$_GET['q']}\";",
        "echo $ok ? $_GET['q'] : '';",
        "die('No such page: ' . $_SERVER['REQUEST_URI']);",
        "echo $_SERVER['HTTP_USER_AGENT'];",
        "printf('%s', $_GET['q']);",
    ],
    "php-tls-check-disabled": [
        "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);",
        "curl_setopt_array($c, [CURLOPT_SSL_VERIFYHOST => 0]);",
        "stream_context_create(['ssl' => ['verify_peer' => FALSE]]);",
        "wp_remote_get($u, array('sslverify' => false));",
        "new Client(['verify' => false]);",
        "Http::withoutVerifying()->get($u);",
    ],
    "php-weak-password-hash": [
        "$hash = md5($password);",
        "$hash = sha1($salt . $_POST['password']);",
        "$hash = hash('sha256', $this->userPassword);",
        "if (md5(trim($_POST['pass'])) === $row['hash']) {}",
    ],
    "php-open-redirect": [
        "header('Location: ' . $_GET['next']);",
        "$to = $_GET['next']; header(\"Location: $to\");",
        "header('Location: https://' . $_GET['host']);",
        "wp_redirect($_GET['next']);",
    ],
    "php-weak-random": [
        "$token = md5(uniqid(rand(), true));",
        "$this->resetToken = mt_rand(100000, 999999);",
        "for (;;) { $password .= $letters[mt_rand(0, 61)]; }",
        "$a = ['csrf_token' => sha1(mt_rand())];",
    ],
    "php-eval": ["eval($code);", "eval('$x = ' . $y . ';');"],
    "php-variable-overwrite": [
        'extract($_POST);',
        "parse_str($_SERVER['QUERY_STRING']);",
    ],
    "php-mail-injection": [
        "mail('a@example.com', 'Hi', $text, 'From: ' . $_POST['email']);",
    ],
    "php-ldap-injection": [
        "ldap_search($c, 'dc=a', '(uid=' . $_POST['u'] . ')');",
    ],
    "php-xpath-injection": [
        "$x->query(\"//u[@n='\" . $_GET['n'] . \"']\");",
        '$xpath->query("//user[name=\'" . $_GET[\'n\'] . "\']");',
        "$xml->xpath('//a[b=' . $_GET['b'] . ']');",
    ],
    "php-xxe": [
        '$doc->loadXML($text, LIBXML_NOENT);',
    ],
    "php-weak-encryption": [
        "openssl_encrypt($a, 'des-ede3-cbc', $key);",
        "openssl_encrypt($a, 'AES-256-ECB', $key);",
        "mcrypt_encrypt(MCRYPT_DES, $key, $a, 'cbc');",
    ],
    "php-template-injection": [
        "$twig->createTemplate($_POST['t'])->render();",
        "Blade::render($_GET['t']);",
    ],
    "php-cors-any-site": [
        "header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);",
        'header("Access-Control-Allow-Origin: {$_SERVER[\'HTTP_ORIGIN\']}");',
    ],
    "php-insecure-cookie": [
        "setcookie('a', $b, ['httponly' => false]);",
        "ini_set('session.cookie_httponly', 0);",
    ],
}

SAFE = [
    "if (hash_equals(hash_hmac('sha256', $b, $k), $_SERVER['HTTP_X_SIG'])) { f(); }",
    "$s = hash_hmac('sha256', $b, $k); if ($s === '' || $s == null || $a == $b) { f(); }",
    "$s = hash_hmac('sha256', $b, $k); if ('' === $s || false !== $s || $a && null == $s) { f(); }",
    "if (hash('sha256', $b) == $c) { f(); }",
    "Post::create($request->validated()); Post::create($request->only(['a']));",
    "Post::create(['a' => $request->input('a')]); $d = $request->all(); Post::create(['a' => $d['a']]);",
    "class A { protected $guarded = []; protected $fillable = []; }",
    "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . bin2hex(random_bytes(16)) . '.jpg');",
    "define('WP_DEBUG', false); ini_set('display_errors', 0); ini_set('log_errors', 1);",
    "$v = $_GET['a']; if ($v != 's') { $v = esc_attr($v); echo \"<i title='$v'>x</i>\"; }",
    "$v = $_GET['a']; if ($b) { $v = 'x'; } $v = 'y'; echo \"<b>$v</b>\";",
    "$a = array_map('intval', $_POST['a']); foreach ($a as $b) { echo '<b>' . $b; }",
    "header('Content-Type: text/plain'); echo $_SERVER['REQUEST_URI'];",
    "$key = md5($this->password . $iv);",
    "$key = md5($this->password . substr($iv, 0, 8));",
    "$defaults = ['Domain' => null, 'HttpOnly' => false];",
    "$e = filter_var($_POST['e'], FILTER_VALIDATE_EMAIL); mail($to, 'Hi', $m, \"From: $e\");",
    "extract(['a' => 1]);",
    "parse_str($_SERVER['QUERY_STRING'], $values);",
    "mail($to, 'Hi', $_POST['text'], 'From: a@example.com');",
    ("ldap_search($c, 'dc=a', '(uid=' . ldap_escape($_POST['u'], '',"
         " LDAP_ESCAPE_FILTER) . ')');"),
    "$xpath->query('//user');",
    '$doc->loadXML($text, LIBXML_NONET);',
    "openssl_encrypt($a, 'aes-256-gcm', $key, 0, $iv, $tag);",
    "$twig->render('a.html', ['a' => $_GET['a']]);",
    "header('Access-Control-Allow-Origin: *');",
    ("$o = $_SERVER['HTTP_ORIGIN']; if (in_array($o, $allowed)) {"
         " header('Access-Control-Allow-Origin: ' . $o); }"),
    "setcookie('a', $b, ['httponly' => true]);",
    "ini_set('session.cookie_httponly', 1);",
    # SQL
    "$s = $pdo->prepare('SELECT * FROM a WHERE b = ?'); $s->execute([$_GET['b']]);",
    "$id = (int) $_GET['id']; $db->query(\"SELECT * FROM a WHERE id = $id\");",
    "$id = $_GET['id']; $id = intval($id); $db->query('SELECT ' . $id);",
    "$_GET['id'] = (int) $_GET['id']; $db->query('SELECT ' . $_GET['id']);",
    "$db->query(sprintf('SELECT * FROM a WHERE id = %d', $_GET['id']));",
    "$db->query(\"SELECT '\" . mysqli_real_escape_string($db, $_GET['a']) . \"'\");",
    "$a = $db->real_escape_string($_GET['a']); $db->query(\"SELECT 1 WHERE a LIKE '%$a%'\");",
    "$a = \"'\" . $db->real_escape_string($_GET['a']) . \"'\"; $db->query(\"SELECT 1 WHERE a = $a\");",
    "$db->query('SELECT 1 WHERE a = \\'' . $db->real_escape_string($_GET['a']) . '\\'');",
    "$db->query(\"SELECT 1 WHERE a = \\\"{$db->real_escape_string($_GET['a'])}\\\"\");",
    "$db->query(sprintf(\"SELECT 1 WHERE a = '%s'\", esc_sql($_GET['a'])));",
    "$q = \"SELECT 1 WHERE a = '\"; $q .= esc_sql($_GET['a']); $q .= \"'\"; $db->query($q);",
    "$wpdb->query($wpdb->prepare('DELETE FROM a WHERE b = %s', $_POST['b']));",
    "$db->query('SELECT * FROM a ORDER BY ' . ($_GET['a'] === 'x' ? 'x' : 'y'));",
    "$db->query('SELECT ' . $columns[$_GET['column']]);",
    "function a() { $id = $_GET['id']; } function b($id) { $db->query('SELECT ' . $id); }",
    "$search->query($_GET['q']);",
    "foreach ($_POST['a'] as $a) { $a = (int) $a; $b[] = $a; } $db->query('SELECT ' . $b);",
    "$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT); $db->query('SELECT ' . $id);",
    "pg_query($c, 'SELECT * FROM ' . pg_escape_identifier($_GET['a']));",
    "$db->query('SELECT ' . filter_var($_GET['ip'], FILTER_VALIDATE_IP));",
    # Not code
    "// eval($_GET['a']);\n# system($_GET['a']);\n/* echo $_GET['a']; */",
    "$a = 'eval($_GET[1]);'; $b = <<<'X'\necho $_GET['a'];\nX;",
    "?>eval($_GET['a']); echo $_GET['b'];<?php",
    "class A { function eval($a) {} function system($b) {} } $a->eval($_GET['a']);",
    # Commands and files
    "system('ping ' . escapeshellarg($_GET['host']));",
    "exec('uptime'); $pdo->exec('DELETE FROM a');",
    "include 'pages/home.php'; include $pages[$_GET['page']];",
    "readfile('files/' . basename($_GET['name']));",
    "readfile($_FILES['name']['tmp_name']);",
    "unserialize($_COOKIE['a'], ['allowed_classes' => false]);",
    "file_get_contents('https://api.example.com/search?q=' . $_GET['q']);",
    "$u = 'https://api.example.com/?q=' . $_GET['q']; $c = curl_init($u);",
    # Pages
    "echo htmlspecialchars($_GET['q'], ENT_QUOTES);",
    "header('Content-Type: application/json; charset=utf-8'); echo json_encode($_GET);",
    "echo json_encode($_GET, JSON_HEX_TAG | JSON_HEX_AMP);",
    "?><script>var a = <?= json_encode($_GET['q']) ?>;</script><?php",
    "printf('<script>var a = %s;</script>', json_encode($_GET['q']));",
    "?><form action=\"a.php?action=<?= htmlspecialchars($_GET['q']) ?>\"><?php",
    "echo '<script>var a = ' . json_encode($_GET['q']) . '</script>';",
    "?><a href=\"/search?q=<?= htmlspecialchars($_GET['q']) ?>\"><?php",
    "?><a href=\"<?= htmlspecialchars('/a/' . $_GET['q']) ?>\"><?php",
    "?><input value=\"<?= htmlspecialchars($_GET['q']) ?>\"><?php",
    # Variables outside a function
    "$q = $_GET['q']; function a() { echo $q; }",
    "$q = $_GET['q']; $f = function () { echo $q; };",
    "$q = $_GET['q']; $f = function ($q) use ($p) { echo $q; };",
    "$q = $_GET['q']; function a() { global $p; echo $q; } function b() { echo $q; }",
    "echo count($_POST), strlen($_GET['q']);",
    "echo isset($_GET['q']) ? 'yes' : 'no';",
    "echo $_GET['a'] == 'b' ? 'yes' : 'no';",
    "switch ($x) { case $_GET['a']: echo 'yes'; }",
    "echo $_SERVER['SERVER_NAME'];",
    # Certificates
    "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);",
    "curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 2);",
    "curl_setopt($c, CURLOPT_HEADER, false);",
    "$a = ['verify_peer' => true, 'x' => false];",
    # Hashes and random numbers
    "$key = md5($url); $hash = password_hash($password, PASSWORD_DEFAULT);",
    "$token = bin2hex(random_bytes(32)); $color = $colors[mt_rand(0, 5)];",
    "$token = hash('sha256', random_bytes(32) . uniqid());",
    "if (mt_rand(0, 9) == 1) { $token = $old; }",
    # Redirects
    "header('Location: /search?q=' . $_GET['q']);",
    "header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);",
    "header('X-Name: ' . $_GET['a']);",
    # eval of a fixed text
    "eval('return 1;');",
]


def found(code):
    return [problem.rule.id for problem in PHP.find("<?php " + code)]


@pytest.mark.parametrize(
    "rule_id, code", [(rule, code) for rule, codes in RISKY.items() for code in codes]
)
def test_risky_code_is_found(rule_id, code):
    assert set(found(code)) == {rule_id}


@pytest.mark.parametrize("code", SAFE)
def test_similar_safe_code_is_not(code):
    assert found(code) == []


@pytest.mark.parametrize("code, expected", [
    # Both apply: the visitor can give a web address or the name of a file.
    ("file_get_contents($_GET['url']);", {"php-ssrf", "php-path-traversal"}),
    ("$f = fopen(trim($_GET['url']), 'r');", {"php-ssrf", "php-path-traversal"}),
    ("readfile('https://' . $_GET['host']);", {"php-ssrf"}),
    ("readfile(\"http://{$_GET['host']}/a\");", {"php-ssrf"}),
    ("readfile('files/' . $_GET['name']);", {"php-path-traversal"}),
    ("unlink($_GET['name']);", {"php-path-traversal"}),
    ("readfile('https://example.com/' . $_GET['name']);", set()),
])
def test_functions_that_open_files_and_addresses(code, expected):
    assert set(found(code)) == expected


def test_json_without_a_header_is_less_certain():
    [problem] = PHP.find("<?php echo json_encode($_GET);")
    assert problem.confidence == "low"


def test_every_rule_has_an_example():
    assert set(RISKY) == set(PHP.rules())
    for rule in PHP.rules().values():
        assert rule.fix and rule.description


@pytest.mark.parametrize("check", [
    "if (!in_array($_GET['p'], $allowed)) { exit; }",
    "if (preg_match('/^[a-z]+$/', $_GET['p']))",
    "if (isset($pages[$_GET['p']]))",
])
def test_a_value_that_was_checked_is_less_certain(check):
    include = "include $_GET['p'] . '.php';"
    [problem] = PHP.find(f"<?php {include}")
    assert problem.confidence == "high"
    [problem] = PHP.find(f"<?php {check} {include}")
    assert problem.confidence == "low"


def test_line_numbers_and_repeats():
    code = "<html>\n<?php\n\necho $_GET['a'], $_GET['b'];\n$x = 'a\nb';\n?>\n<?= $_GET['c'] ?>"
    assert [problem.line for problem in PHP.find(code)] == [4, 8]


@pytest.mark.parametrize("name, expected", [
    ("a.php", True), ("A.PHP", True), ("view.phtml", True), ("a.inc", True),
    ("a.py", False), ("php", False), ("a.php.txt", False),
])
def test_php_files_are_recognized(name, expected):
    assert PHP.matches(name) == expected


@pytest.mark.parametrize("code", [
    "'", '"', "`", '"{$a', '"{$a["', "<<<A\n", "<<<'A'\nx", "/*", "}", ")", "]", "$", "\\",
    "f(", "[", "function", "function (", "foreach ($a as", "$a = ", "=", "=>", "->a", "a::",
    '"${a', '"$a[', "?", "echo", "new", "(int)", "case", "if (", '"$a}{$b)"',
])
def test_broken_code_does_not_stop_the_scan(code):
    PHP.find("<?php " + code)
    PHP.find("<?php " + code + " echo $_GET['a'];")


HOSTILE = {
    "echo": "echo ", "call": "exec(", "array": "[", "index": "$a[", "assign": "$a=",
    "string": '"{$a[', "interpolation": '"$a', "comment": "/*", "single": "'\\", "open": "<?php ",
    "heredoc": "<<<A\n", "nowdoc": "<<<'A'\n", "closure": "function() {", "space": " ",
    "minus": "-", "word": "a", "slash": "\\", "ternary": "$a ? ", "close": "})]",
    "dollar": "$", "path": "'/a", "echo_tag": "<?=", "comma": "$_GET,", "dot": "$_GET.",
    "blocks": "{}$a=$_GET;", "newlines": "<<<A\n\n \n", "nested": '$a["$a[b]"].',
    "cast": "(int ", "digits": "1", "script": "?><script <?php ", "quotes": "$a.'\\''.", "global": "global $a,", "braces": '"{',
}


@pytest.mark.parametrize("piece", HOSTILE.values(), ids=HOSTILE.keys())
def test_crafted_files_cannot_make_the_checks_hang(piece):
    text = "<?php " + piece * (400_000 // len(piece))
    start = time.perf_counter()
    try:
        PHP.find(text)
    except TooDeep:
        pass
    assert time.perf_counter() - start < 20
