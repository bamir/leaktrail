"""C# code that should be reported, and similar code that should not."""


def controller(code):
    return (
        "using System;\nnamespace Shop {\n[Route(\"api\")]\n"
        "public class HomeController : Controller {\n" + code + "\n}\n}"
    )


RISKY = {
    "sql-injection": [
        controller('public IActionResult A(string id) {\n var cmd = new SqlCommand('
                   '"SELECT * FROM a WHERE b = \'" + id + "\'", conn);\n return View(); }'),
        controller('[HttpGet("{id}")]\npublic async Task<IActionResult> A(string id) {\n'
                   ' var q = $"SELECT * FROM a WHERE b = \'{id}\'";\n'
                   ' return Ok(await db.QueryAsync<User>(q)); }'),
        controller('public ActionResult A() { cmd.CommandText = "SELECT * FROM a WHERE b = " +'
                   ' Request.Query["b"]; return View(); }'),
        controller('public ActionResult A() { var u = ctx.Users.FromSqlRaw('
                   '$"SELECT * FROM a WHERE b = {Request.Form["b"]:N2}"); return View(u); }'),
        controller('public ActionResult A(Filter filter) { using (var c = new SqlCommand('
                   '@"SELECT * FROM a WHERE b = ""x"" AND c = " + filter.Name, conn)) { }'
                   ' return View(); }'),
        'app.MapGet("/a", async (string q, Db db) => await db.QueryAsync('
        '"SELECT * FROM a WHERE b = " + q));',
        controller('public ActionResult A(string id) => Ok(db.Query('
                   '"SELECT * FROM a WHERE id = " + id));'),
    ],
    "code-injection": [
        controller('public async Task<IActionResult> A([FromBody] string code) {'
                   ' return Ok(await CSharpScript.EvaluateAsync(code)); }'),
    ],
    "command-injection": [
        controller('public IActionResult A(string h) {'
                   ' Process.Start("cmd.exe", "/c ping " + h); return Ok(); }'),
        controller('public IActionResult A(string h) { var p = new ProcessStartInfo {'
                   ' FileName = "ping", Arguments = h }; return Ok(); }'),
    ],
    "unsafe-deserialization": [
        "class A { object B(Stream s) { var f = new BinaryFormatter(); return f.Deserialize(s); } }",
        "class A { void B() { var s = new JsonSerializerSettings {"
        " TypeNameHandling = TypeNameHandling.All }; } }",
    ],
    "path-traversal": [
        controller('public IActionResult A(string f) {'
                   ' return Ok(System.IO.File.ReadAllText(Path.Combine(root, f))); }'),
        controller('public async Task<IActionResult> A(IFormFile file) { using var s ='
                   ' new FileStream(Path.Combine(root, file.FileName), FileMode.Create);'
                   ' return Ok(); }'),
    ],
    "ssrf": [
        controller('public async Task<IActionResult> A(string url) {'
                   ' return Ok(await _httpClient.GetStringAsync(url)); }'),
        controller('public IActionResult A() { WebRequest.Create(Request.Query["u"]);'
                   ' return Ok(); }'),
    ],
    "xss": [
        controller('public IActionResult A(string name) {'
                   ' return Content("<h1>" + name + "</h1>", "text/html"); }'),
        controller('public ActionResult A() { Response.Write(Request["name"]); return null; }'),
        controller('public ActionResult A(string n) { return View(new HtmlString(n)); }'),
    ],
    "tls-check-disabled": [
        "class A { void B() { handler.ServerCertificateCustomValidationCallback ="
        " (m, c, ch, e) => true; } }",
        "class A { void B() { ServicePointManager.ServerCertificateValidationCallback +="
        " delegate { return true; }; } }",
        "class A { void B() { var h = new HttpClientHandler {"
        " ServerCertificateCustomValidationCallback ="
        " HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; } }",
    ],
    "weak-password-hash": [
        "class A { void B(string password) { using var md5 = MD5.Create();"
        " var h = md5.ComputeHash(Encoding.UTF8.GetBytes(password)); } }",
        "class A { byte[] B(User user) => SHA256.HashData(Encoding.UTF8.GetBytes("
        "user.Password)); }",
    ],
    "open-redirect": [
        controller("public IActionResult Login(string returnUrl) { return Redirect(returnUrl); }"),
        controller('public void A() { Response.Redirect(Request.QueryString["next"]); }'),
    ],
    "weak-random": [
        "class A { void B() { var random = new Random(); var token ="
        " random.Next(100000, 999999).ToString(); } }",
        "class A { string GenerateToken() { return Random.Shared.Next().ToString(); } }",
    ],
    "regex-injection": [
        controller('public IActionResult A(string p) { return Ok(Regex.IsMatch(text, p)); }'),
        controller('public IActionResult A(string p) { var r = new Regex(p); return Ok(); }'),
    ],
    "ldap-injection": [
        controller('public IActionResult A(string u) { var d = new DirectorySearcher(entry);'
                   ' d.Filter = "(uid=" + u + ")"; return Ok(); }'),
        controller('public IActionResult A(string u) { searcher.Filter = "(uid=" + u'
         ' + ")"; return Ok(); }'),
        controller('public IActionResult A(string u) { var s = new'
         ' DirectorySearcher($"(uid={u})"); return Ok(); }'),
    ],
    "xpath-injection": [
        controller('public IActionResult A(string n) { return'
         ' Ok(doc.SelectSingleNode("//user[name=\'" + n + "\']")); }'),
    ],
    "cors-any-site": [
        controller('public IActionResult A() {'
         ' Response.Headers.Add("Access-Control-Allow-Origin",'
         ' Request.Headers["Origin"]); return Ok(); }'),
        controller('public IActionResult A() {'
         ' Response.Headers["Access-Control-Allow-Origin"] ='
         ' Request.Headers["Origin"]; return Ok(); }'),
        ('class A { void B() { policy.SetIsOriginAllowed(origin =>'
         ' true).AllowCredentials(); } }'),
    ],
    "weak-encryption": [
        'class A { void B() { var d = DES.Create(); } }',
        'class A { void B() { var d = new TripleDESCryptoServiceProvider(); } }',
        'class A { void B() { aes.Mode = CipherMode.ECB; } }',
    ],
    "csrf-disabled": [
        "[IgnoreAntiforgeryToken]\npublic class A : PageModel { public void OnGet() { } }",
        controller('[IgnoreAntiforgeryToken]\npublic IActionResult A() { return Ok(); }'),
    ],
    "old-tls": [
        "class A { void B() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12"
        " | SecurityProtocolType.Ssl3; } }",
        ('class A { void B() { ServicePointManager.SecurityProtocol ='
         ' SecurityProtocolType.Tls; } }'),
    ],
    "xxe": [
        'class A { void B() { doc.XmlResolver = new XmlUrlResolver(); } }',
    ],
    "jwt-not-verified": [
        ('class A { void B() { var p = new TokenValidationParameters {'
         ' RequireSignedTokens = false }; } }'),
    ],
    "insecure-cookie": [
        'class A { void B() { var o = new CookieOptions { HttpOnly = false }; } }',
    ],
}

SAFE = [
    "class A { void B() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12"
    " | SecurityProtocolType.Tls13; } }",
    controller('public IActionResult A(string u) { grid.Filter = u; return Ok(); }'),
    controller('public IActionResult A(string p) { return Ok(Regex.IsMatch(text,'
         ' Regex.Escape(p))); }'),
    controller('public IActionResult A(string p) { return Ok(Regex.IsMatch(p, "^a+$")); }'),
    controller('public IActionResult A(string u) { searcher.Filter = "(uid=a)";'
         ' return Ok(); }'),
    controller('public IActionResult A() {'
         ' Response.Headers.Add("Access-Control-Allow-Origin",'
         ' "https://example.com"); return Ok(); }'),
    ('class A { void B() { policy.SetIsOriginAllowed(origin =>'
         ' allowed.Contains(origin)); } }'),
    'class A { void B() { var a = Aes.Create(); a.Mode = CipherMode.CBC; } }',
    ('class A { void B() { ServicePointManager.SecurityProtocol ='
         ' SecurityProtocolType.Tls12; } }'),
    'class A { void B() { doc.XmlResolver = null; } }',
    'class A { void B() { var o = new CookieOptions { HttpOnly = true }; } }',
    controller('public IActionResult A() { using var r = new StreamReader(Request.Body);'
               ' return Ok(); }'),
    controller('public IActionResult A(string id) { var cmd = new SqlCommand('
               '"SELECT * FROM a WHERE b = @id", conn);\n'
               ' cmd.Parameters.AddWithValue("@id", id); return View(); }'),
    controller('public IActionResult A(int id) { return Ok(db.Query('
               '$"SELECT * FROM a WHERE id = {id}")); }'),
    controller('public IActionResult A(string id) { return Ok(db.Query('
               '$"SELECT * FROM a WHERE id = {int.Parse(id)}")); }'),
    controller('public IActionResult A(string id) { return Ok(ctx.Users.FromSqlInterpolated('
               '$"SELECT * FROM a WHERE id = {id}")); }'),
    controller('public IActionResult A(string id) { return Ok(db.Query('
               '"SELECT * FROM a WHERE id = @id", new { id })); }'),
    "class Repository { void B(string id) { db.Execute(\"DELETE FROM a WHERE id = \" + id); } }",
    controller('private IActionResult A(string id) {'
               ' db.Execute("DELETE FROM a WHERE id = " + id); return Ok(); }'),
    controller('public IActionResult A(string f) { return Ok(System.IO.File.ReadAllText('
               'Path.Combine(root, Path.GetFileName(f)))); }'),
    controller('public async Task<IActionResult> A(string key) {'
               ' return Ok(await _cache.GetStringAsync(key)); }'),
    controller('public async Task<IActionResult> A(string q) { return Ok(await'
               ' _httpClient.GetStringAsync($"https://api.example.com/?q={q}")); }'),
    controller('public IActionResult A(string n) { return Content(n); }'),
    controller('public IActionResult A(string n) { return Content('
               'HtmlEncoder.Default.Encode(n), "text/html"); }'),
    controller('public IActionResult A(string n) { return LocalRedirect(n); }'),
    controller('public IActionResult A(string id) { return Redirect("/users/" + id); }'),
    "class A { void B() { handler.ServerCertificateCustomValidationCallback ="
    " (m, c, ch, e) => e == SslPolicyErrors.None; } }",
    "class A { void B() { var h = md5.ComputeHash(fileBytes); } }",
    "class A { void B() { var token = Guid.NewGuid().ToString(); var i = new Random().Next(5); } }",
    "class A { void B() { var s = new JsonSerializerSettings {"
    " TypeNameHandling = TypeNameHandling.None }; } }",
    "#region Don't stop here\nclass A {\n"
    "// Process.Start(\"cmd.exe\", Request.Query[\"a\"]);\n"
    "string a = @\"C:\\\"; string b = \"Process.Start(Request.Query)\"; char c = '\"'; }\n"
    "#endregion",
    'class A { string b = """\n "quoted" Process.Start(Request.Query["a"])\n """; }',
]
