"""Go code that should be reported, and similar code that should not."""


def handler(code, imports=""):
    return (
        "package main\n\nimport (\n\t\"net/http\"\n\t\"fmt\"\n" + imports + "\n)\n\n"
        "func handle(w http.ResponseWriter, r *http.Request) {\n" + code + "\n}\n"
    )


EXEC = '\t"os/exec"'
RISKY = {
    'unsafe-compare': [
        'import "crypto/hmac"\nfunc a(r *http.Request) {\nmac := hmac.New(sha256.New, k)\nmac.Write(b)\nif hex.EncodeToString(mac.Sum(nil)) != r.Header.Get("X-Sig") { return }\n}',
    ],
    "sql-injection": [
        handler('id := r.URL.Query().Get("id")\n'
                'rows, err := db.Query("SELECT * FROM a WHERE id = " + id)'),
        handler('q := fmt.Sprintf("SELECT * FROM a WHERE b = \'%s\'", r.FormValue("b"))\n'
                'row := s.db.QueryRowContext(r.Context(), q)'),
        handler('q := `SELECT * FROM a WHERE b = ` + r.PostFormValue("b")\n'
                'if _, err := db.Exec(q); err != nil {\n\treturn\n}'),
        "package a\nfunc a(c *gin.Context) {\n\tdb.Raw(\"SELECT * FROM a WHERE b = \" + "
        "c.Query(\"b\"))\n}",
        "package a\nfunc a(c *gin.Context) {\n\tid := c.Param(\"id\")\n"
        "\tpool.Query(ctx, \"SELECT * FROM a WHERE b = \"+id)\n}",
        handler('for _, id := range r.Form["id"] {\n\tdb.Exec("DELETE FROM a WHERE id = " + id)\n}'),
        "package a\nfunc a() {\n\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, "
        "r *http.Request) {\n\t\tdb.Query(\"SELECT \" + r.FormValue(\"a\"))\n\t})\n}",
        handler('var sb strings.Builder\nsb.WriteString("SELECT * FROM a WHERE b = ")\n'
                'sb.WriteString(r.FormValue("b"))\ndb.Query(sb.String())'),
    ],
    "command-injection": [
        handler('exec.Command("sh", "-c", "ping " + r.FormValue("host")).Run()', EXEC),
        handler('cmd := exec.CommandContext(ctx, r.FormValue("program"))', EXEC),
    ],
    "path-traversal": [
        handler('f, err := os.Open(filepath.Join(base, r.URL.Query().Get("f")))'),
        handler('name := mux.Vars(r)["name"]\ndata, _ := os.ReadFile("files/" + name)'),
        handler('http.ServeFile(w, r, "files/" + r.FormValue("f"))'),
    ],
    "ssrf": [
        handler('resp, err := http.Get(r.URL.Query().Get("url"))'),
        handler('req, err := http.NewRequest("GET", "http://" + r.FormValue("h"), nil)'),
    ],
    "xss": [
        handler('fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name"))'),
        handler('w.Write([]byte("<p>" + r.FormValue("a") + "</p>"))'),
        handler('data := template.HTML(r.FormValue("a"))'),
    ],
    "tls-check-disabled": [
        "package a\nvar t = &http.Transport{TLSClientConfig: &tls.Config{"
        "InsecureSkipVerify: true}}",
        "package a\nfunc a() {\n\tconfig.InsecureSkipVerify = true\n}",
    ],
    "weak-password-hash": [
        "package a\nfunc a(password string) {\n\th := sha256.Sum256([]byte(password))\n}",
        "package a\nfunc a(u User) {\n\th := md5.New()\n\th.Write([]byte(u.Password))\n}",
    ],
    "open-redirect": [
        handler('http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)'),
        "package a\nfunc a(c echo.Context) error {\n\treturn c.Redirect(302, "
        "c.QueryParam(\"next\"))\n}",
    ],
    "weak-random": [
        'package a\nimport "math/rand"\nfunc a() {\n\ttoken := fmt.Sprint(rand.Intn(1000000))\n}',
        'package a\nimport "math/rand"\nfunc generateToken() string {\n'
        '\treturn strconv.Itoa(rand.Int())\n}',
    ],
    "ldap-injection": [
        handler('q := ldap.NewSearchRequest(base, 2, 0, 0, 0, false, "(uid=" +'
         ' r.FormValue("u") + ")", nil, nil)'),
    ],
    "template-injection": [
        handler('t, err := template.New("a").Parse(r.FormValue("t"))'),
    ],
    "cors-any-site": [
        handler('w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))'),
        handler('origin := r.Header.Get("Origin")\n'
         'w.Header().Add("Access-Control-Allow-Origin", origin)'),
    ],
    "weak-encryption": [
        'package a\nfunc a() {\n\tb, err := des.NewCipher(key)\n}',
        'package a\nfunc a() {\n\tb, err := rc4.NewCipher(key)\n}',
    ],
    "jwt-not-verified": [
        'package a\nfunc a() {\n\tt, _, err := parser.ParseUnverified(text, claims)\n}',
    ],
    "ssh-host-unchecked": [
        ('package a\n'
         'var c = &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}'),
    ],
    "old-tls": [
        'package a\nvar c = &tls.Config{MinVersion: tls.VersionTLS10}',
    ],
    "insecure-cookie": [
        'package a\nvar c = http.Cookie{Name: "session", HttpOnly: false}',
    ],
}

SAFE = [
    handler('o := r.Header.Get("Origin")\nfor _, a := range allowed {\n\tif a == o {\n'
            '\t\tw.Header().Set("Access-Control-Allow-Origin", o)\n\t}\n}'),
    handler('q := ldap.NewSearchRequest(base, 2, 0, 0, 0, false, "(uid=" +'
         ' ldap.EscapeFilter(r.FormValue("u")) + ")", nil, nil)'),
    handler('t, err := template.New("a").Parse("<p>{{.}}</p>")\n'
         't.Execute(w, r.FormValue("t"))'),
    handler('w.Header().Set("Access-Control-Allow-Origin", "*")'),
    handler('origin := r.Header.Get("Origin")\n'
         'if allowed[origin] {\n'
         '\tw.Header().Set("Access-Control-Allow-Origin", origin)\n'
         '}'),
    'package a\nfunc a() {\n\tb, err := aes.NewCipher(key)\n}',
    'package a\nvar c = &tls.Config{MinVersion: tls.VersionTLS12}',
    'package a\nvar c = &ssh.ClientConfig{HostKeyCallback: ssh.FixedHostKey(key)}',
    handler('db.Query("SELECT * FROM a WHERE id = ?", r.FormValue("id"))'),
    handler('db.QueryContext(ctx, "SELECT * FROM a WHERE id = $1", r.FormValue("id"))'),
    handler('id, err := strconv.Atoi(r.FormValue("id"))\n'
            'db.Query(fmt.Sprintf("SELECT * FROM a WHERE id = %d", id))'),
    handler('exec.Command("ls", r.FormValue("d")).Run()', EXEC),
    handler('os.Open(filepath.Join(base, filepath.Base(r.FormValue("f"))))'),
    handler('http.Get("https://api.example.com/?q=" + r.FormValue("q"))'),
    handler('fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(r.FormValue("a")))'),
    handler('w.Header().Set("Content-Type", "application/json")\nw.Write([]byte(r.FormValue("a")))'),
    handler('fmt.Fprintf(os.Stderr, "<b>%s</b>", r.FormValue("a"))'),
    handler('fmt.Fprintf(w, "Hello %s", r.FormValue("a"))'),
    handler('http.Redirect(w, r, "/users/" + r.FormValue("id"), 302)'),
    handler('// db.Query("SELECT " + r.FormValue("a"))\n/* db.Query(r.FormValue("a")) */\n'
            "c := '\"'\ns := `\\`\nt := \"db.Query(r.FormValue)\""),
    "package a\nvar t = &tls.Config{InsecureSkipVerify: false}",
    "package a\nfunc a() {\n\th := sha256.Sum256(data)\n}",
    'package a\nimport "crypto/rand"\nfunc a() {\n\ttoken, err := rand.Int(rand.Reader, max)\n}',
    'package a\nimport "math/rand"\nfunc a() {\n\tdelay := rand.Intn(10)\n}',
    "package a\nfunc a(r *http.Request) {\n\tid := r.FormValue(\"id\")\n}\n"
    "func b(id string) {\n\tdb.Query(\"SELECT \" + id)\n}",
    "package a\ntype A struct {\n\tID string `db:\"id\"`\n}\nfunc (a *A) Get() (int, error) {\n"
    "\tif a.ID == \"\" {\n\t\treturn 0, nil\n\t}\n\treturn 1, nil\n}",
    'import "crypto/hmac"\nfunc a() {\nmac := hmac.New(sha256.New, k)\nif !hmac.Equal(mac.Sum(nil), sig) { return }\n}',
]
