"""Java code that should be reported, and similar code that should not."""


def servlet(code):
    return (
        "public class A extends HttpServlet {\n"
        "  protected void doGet(HttpServletRequest req, HttpServletResponse resp)"
        " throws IOException {\n" + code + "\n  }\n}"
    )


def controller(code):
    return "@RestController\npublic class A {\n" + code + "\n}"


RISKY = {
    "sql-injection": [
        servlet('Statement st = conn.createStatement();\nResultSet rs = st.executeQuery('
                '"SELECT * FROM a WHERE b = \'" + req.getParameter("b") + "\'");'),
        servlet('String id = req.getParameter("id");\nString sql = "SELECT * FROM a WHERE b="'
                ' + id;\nPreparedStatement ps = conn.prepareStatement(sql);'),
        servlet('StringBuilder sb = new StringBuilder("SELECT * FROM a WHERE b = ");\n'
                'sb.append(req.getParameter("b"));\nst.executeQuery(sb.toString());'),
        servlet('em.createQuery(String.format("from User where name = \'%s\'",'
                ' req.getParameter("n")));'),
        controller('@GetMapping("/a/{id}")\npublic List<User> a(@PathVariable String id) {\n'
                   'return jdbcTemplate.query("SELECT * FROM a WHERE id = " + id, mapper); }'),
        controller('@PostMapping("/a")\npublic void a(@RequestBody UserForm form) {\n'
                   'jdbcTemplate.update("DELETE FROM a WHERE b = \'" + form.getName() + "\'"); }'),
        servlet('for (String id : req.getParameterValues("id")) {'
                ' st.executeUpdate("DELETE FROM a WHERE id = " + id); }'),
        servlet('String q = """\n  SELECT * FROM a WHERE b = \n  """ + req.getParameter("b");\n'
                'try (ResultSet rs = st.executeQuery(q)) { }'),
    ],
    "code-injection": [
        servlet('new ScriptEngineManager().getEngineByName("js").eval(req.getParameter("a"));'),
        servlet('parser.parseExpression(req.getParameter("a")).getValue();'),
    ],
    "command-injection": [
        servlet('Runtime.getRuntime().exec("ping " + req.getParameter("host"));'),
        servlet('new ProcessBuilder("sh", "-c", "ls " + req.getParameter("d")).start();'),
        servlet('String[] c = new String[] {"sh", "-c", req.getParameter("d")};\n'
                'Runtime.getRuntime().exec(c);'),
    ],
    "unsafe-deserialization": [
        servlet("ObjectInputStream in = new ObjectInputStream(req.getInputStream());"),
    ],
    "path-traversal": [
        servlet('File f = new File("/files", req.getParameter("f"));\n'
                'FileInputStream in = new FileInputStream(f);'),
        servlet('byte[] b = Files.readAllBytes(Paths.get("/files/" + req.getParameter("f")));'),
        servlet('new File(base, req.getParameter("f")).delete();'),
        controller('@GetMapping("/a")\npublic Resource a(@RequestParam(name = "f") String f) {\n'
                   'return new FileSystemResource("/files/" + f); }'),
    ],
    "ssrf": [
        servlet('InputStream in = new URL(req.getParameter("u")).openStream();'),
        servlet('URL url = new URL(req.getParameter("u"));\nurl.openConnection();'),
        servlet('restTemplate.getForObject("http://" + req.getParameter("h"), String.class);'),
        servlet('HttpRequest.newBuilder(URI.create(req.getParameter("u"))).build();'),
    ],
    "xss": [
        servlet('resp.getWriter().println("<h1>" + req.getParameter("name") + "</h1>");'),
        servlet('PrintWriter out = resp.getWriter();\nout.print(req.getParameter("name"));'),
        controller('@GetMapping("/")\npublic String a(@RequestParam String name) {\n'
                   'return "<h1>" + name + "</h1>"; }'),
    ],
    "tls-check-disabled": [
        "class A { void a() { c.setHostnameVerifier((host, session) -> true); } }",
        "class A { void a() { b.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE); } }",
        "class A { TrustManager t = new X509TrustManager() {\n"
        "public void checkServerTrusted(X509Certificate[] c, String s) {}\n}; }",
        "class A implements HostnameVerifier { public boolean verify(String h, SSLSession s)"
        " { return true; } }",
    ],
    "weak-password-hash": [
        'class A { void a(String password) { MessageDigest md = MessageDigest.getInstance('
        '"MD5"); byte[] h = md.digest(password.getBytes()); } }',
        "class A { String a(String password) { return DigestUtils.sha256Hex(password); } }",
    ],
    "open-redirect": [
        servlet('resp.sendRedirect(req.getParameter("next"));'),
        controller('@GetMapping("/a")\npublic String a(@RequestParam String next) {\n'
                   'return "redirect:" + next; }'),
    ],
    "weak-random": [
        "class A { String a() { Random r = new Random(); String token ="
        " Long.toHexString(r.nextLong()); return token; } }",
        "class A { private Random random; String generateToken() {"
        ' return "a" + random.nextInt(); } }',
        "class A { void a() { this.resetToken = RandomStringUtils.randomAlphanumeric(20); } }",
    ],
}

SAFE = [
    servlet('resp.getWriter().println("<p>" + HTMLFilter.filter(req.getParameter("a")));'),
    servlet('PreparedStatement ps = conn.prepareStatement("SELECT * FROM a WHERE b = ?");\n'
            'ps.setString(1, req.getParameter("b"));\nps.executeQuery();'),
    servlet('int id = Integer.parseInt(req.getParameter("id"));\n'
            'st.executeQuery("SELECT * FROM a WHERE id = " + id);'),
    servlet('jdbcTemplate.query("SELECT * FROM a WHERE b = ?", mapper, req.getParameter("b"));'),
    controller('@GetMapping("/a/{id}")\npublic void a(@PathVariable Long id) {\n'
               'jdbcTemplate.query("SELECT * FROM a WHERE id = " + id, mapper); }'),
    controller('@GetMapping("/a")\npublic void a(@RequestParam String q) {}\n'
               'void b(String q) { st.executeQuery("SELECT " + q); }'),
    servlet('new ProcessBuilder("ls", req.getParameter("d")).start();'),
    servlet('new FileInputStream(new File(base, new File(req.getParameter("f")).getName()));'),
    servlet('restTemplate.getForObject("https://api.example.com/" + req.getParameter("q"),'
            ' String.class);'),
    servlet('resp.getWriter().println("<h1>" + HtmlUtils.htmlEscape(req.getParameter("n"))'
            ' + "</h1>");'),
    servlet('resp.setContentType("application/json");\n'
            'resp.getWriter().write(req.getParameter("n"));'),
    servlet('// st.executeQuery("SELECT " + req.getParameter("b"));\n'
            '/* eval(req.getParameter("a")) */ char c = \'"\'; String s = "a";'),
    controller('@GetMapping("/")\npublic User a(@RequestParam String name) {\n'
               'return service.find(name); }'),
    "class A { void a() { c.setHostnameVerifier((host, session) -> check(host)); } }",
    "import org.apache.http.conn.ssl.NoopHostnameVerifier;\nclass A {}",
    "class A { boolean verify(String token, Key key) { return true; } }",
    "class A { void a() { byte[] h = MessageDigest.getInstance(\"MD5\").digest(file); } }",
    "class A { void a(String password) { encoder.encode(password); } }",
    servlet('resp.sendRedirect("/users/" + req.getParameter("id"));'),
    "class A { void a() { Random r = new SecureRandom(); String token = \"\" + r.nextLong(); } }",
    "class A { void a() { int index = new Random().nextInt(5); } }",
    "class A { void a() { String token = UUID.randomUUID().toString(); } }",
    servlet('String s = "a".equals(req.getParameter("s")) ? "a" : "b";\n'
            'st.executeQuery("SELECT * FROM a ORDER BY " + s);'),
]
