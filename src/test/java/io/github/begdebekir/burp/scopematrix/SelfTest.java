package io.github.begdebekir.burp.scopematrix;

import io.github.begdebekir.burp.test.T;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** Offline unit tests of the pure logic: JWT claim decoding, token-block parsing, cell classification, the
 *  clear-case flags, Proxy-history selection and the matrix exports. Request-level behaviour is in ScopeMatrixE2E. */
public final class SelfTest {

    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    static String jwt(String claims) {
        return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64(claims) + ".c2ln";
    }

    public static void main(String[] args) {
        long now = 1_800_000_000L;

        // ---- JWT decoding
        String full = jwt("{\"sub\":\"alice\",\"scope\":\"read write\",\"aud\":\"api\",\"azp\":\"web\",\"iss\":\"https://idp\",\"exp\":" + (now + 3600) + "}");
        T.eq("find JWT in Bearer value", full, Jwt.find("Bearer " + full));
        T.eq("find JWT in a cookie header", full, Jwt.find("a=1; at=" + full + "; b=2"));
        T.check("no JWT in an opaque value", Jwt.find("Bearer 9f3c2a7d11") == null);
        Map<String, Object> c = Jwt.claims(full);
        T.eq("claims: sub", "alice", c.get("sub"));
        T.eq("claims: exp numeric", now + 3600, Jwt.seconds(c.get("exp")));
        T.check("garbage payload -> null claims", Jwt.claims("eyJhbGciOiJub25lIn0.!!!.x") == null);
        T.eq("b64url without padding", "{\"a\":1}", Jwt.b64url(b64("{\"a\":1}")));
        T.eq("scope string split", List.of("read", "write"), Jwt.strings("read write", true));
        T.eq("scp array kept", List.of("a", "b"), Jwt.strings(List.of("a", "b"), true));
        T.eq("aud string not split", List.of("api"), Jwt.strings("api", false));

        // ---- token block parsing
        String ro = jwt("{\"scp\":[\"orders:read\"],\"aud\":[\"api\",\"other\"],\"client_id\":\"cli\",\"exp\":" + (now + 60) + "}");
        String exp = jwt("{\"scope\":\"read write\",\"aud\":\"api\",\"exp\":" + (now - 3600) + "}");
        List<Token> ts = Token.parse("# comment\n[full]\nAuthorization: Bearer " + full + "\n"
                + "[readonly]\nAuthorization: Bearer " + ro + "\n"
                + "[expired]\nAuthorization: Bearer " + exp + "\n"
                + "[partner]\n@owner-not\nX-Api-Key: abc123\n@aud partner-api\n@scope read\n@expect reject\n");
        T.eq("four tokens", 4, ts.size());
        T.check("first token is owner by default", ts.get(0).owner && !ts.get(1).owner);
        T.check("full token decoded as JWT", ts.get(0).jwt);
        T.eq("full scopes", List.of("read", "write"), ts.get(0).scopes);
        T.eq("full aud", List.of("api"), ts.get(0).aud);
        T.eq("full client from azp", "web", ts.get(0).client);
        T.eq("readonly scp array", List.of("orders:read"), ts.get(1).scopes);
        T.eq("readonly client from client_id", "cli", ts.get(1).client);
        T.eq("readonly aud array", 2, ts.get(1).aud.size());
        T.check("expired token detected", ts.get(2).isExpired(now, 60));
        T.check("valid token not expired", !ts.get(0).isExpired(now, 60));
        T.check("opaque token is not a JWT", !ts.get(3).jwt);
        T.eq("directive aud on opaque token", List.of("partner-api"), ts.get(3).aud);
        T.eq("directive scope on opaque token", List.of("read"), ts.get(3).scopes);
        T.check("@expect reject parsed", ts.get(3).expectReject);
        T.eq("header names collected", "[Authorization, X-Api-Key]", Token.headerNames(ts).toString());
        List<Token> marked = Token.parse("[a]\nAuthorization: Bearer x\n[b]\n@owner\nAuthorization: Bearer y\n");
        T.check("@owner marks the owner", !marked.get(0).owner && marked.get(1).owner);
        List<Token> over = Token.parse("[x]\nAuthorization: Bearer " + full + "\n@scope read\n@expired\n");
        T.eq("directive overrides JWT scope", List.of("read"), over.get(0).scopes);
        T.check("@expired overrides exp", over.get(0).isExpired(now, 0));
        T.check("summary mentions EXPIRED", over.get(0).summary(now).contains("EXPIRED"));
        T.check("describe shows scope", ts.get(1).describe(now).contains("orders:read"));
        T.check("empty text = no tokens", Token.parse("# nothing\n").isEmpty());

        // ---- token box validation (shown inline under the box)
        String okBox = "[full]\n@owner\nAuthorization: Bearer " + full + "\n[readonly]\nAuthorization: Bearer " + ro + "\n";
        T.check("valid token box: no problems", Token.problems(okBox).isEmpty());
        T.check("empty box: 'No tokens defined'", Token.problems("# nothing\n").get(0).startsWith("No tokens defined"));
        T.check("one token: asks for another", Token.problems("[a]\nAuthorization: Bearer x\n").get(0).startsWith("Only one token"));
        T.check("unknown directive reported", String.join("|", Token.problems(okBox + "@scpoe read\n")).contains("unknown directive @scpoe"));
        T.check("non-header line reported", String.join("|", Token.problems(okBox + "Bearer abc\n")).contains("line 6: not a [name]"));
        T.check("invalid header name reported", String.join("|", Token.problems(okBox + "X Api Key: 1\n")).contains("is not a valid header name"));
        T.check("@exp without a number reported", String.join("|", Token.problems(okBox + "@exp tomorrow\n")).contains("@exp in [readonly] needs epoch seconds"));
        T.check("token without header reported", String.join("|", Token.problems(okBox + "[empty]\n@scope read\n")).contains("[empty] has no header line"));
        T.check("second @owner reported", String.join("|", Token.problems(okBox + "[b]\n@owner\nAuthorization: Bearer y\n")).contains("[b] is also marked @owner"));
        List<Token> dup = Token.parse("[a]\nAuthorization: Bearer x\n[a]\nAuthorization: Bearer y\n");
        T.eq("duplicate name renamed (distinct matrix columns)", "a#2", dup.get(1).name);
        T.check("duplicate name reported", String.join("|", Token.problems("[a]\nAuthorization: Bearer x\n[A]\nAuthorization: Bearer y\n")).contains("is used twice"));
        T.check("invalid header line not applied", Token.parse("[a]\nBad Header: 1\n").get(0).headers.isEmpty());
        T.check("valid header name", Token.headerNameProblem("X-Api-Key") == null);
        T.check("header name with ( is invalid", Token.headerNameProblem("X(y") != null);

        // ---- other settings validation
        T.check("read-back blank is fine", Judge.readBackProblem("  ") == null);
        T.check("read-back absolute path is fine", Judge.readBackProblem("/api/data/1") == null);
        T.check("read-back URL is fine", Judge.readBackProblem("https://h/api/x") == null);
        T.check("read-back relative path rejected", Judge.readBackProblem("api/data") != null);
        T.check("read-back URL without host rejected", Judge.readBackProblem("https://") != null);
        T.check("read-back with a space rejected", Judge.readBackProblem("/a b") != null);
        List<String> sp = ScopeMatrixExtension.settingsProblems("Authorization, X(y", "api/data", true);
        T.eq("two settings problems", 2, sp.size());
        T.check("bad strip header named", sp.get(0).contains("Extra headers to strip") && sp.get(0).contains("X(y"));
        T.check("bad read-back says the confirmation is skipped", sp.get(1).contains("write confirmation will be skipped"));
        T.check("valid settings: no problems", ScopeMatrixExtension.settingsProblems("Authorization, X-Api-Key", "/x", true).isEmpty());

        // ---- active scan selection
        T.check("scan: GET with token header", Judge.scanCandidate("GET", "/api/data", true, false));
        T.check("scan: GET without token header skipped", !Judge.scanCandidate("GET", "/api/data", false, false));
        T.check("scan: POST skipped by default", !Judge.scanCandidate("POST", "/api/data", true, false));
        T.check("scan: PUT when writes allowed", Judge.scanCandidate("PUT", "/api/data/1", true, true));
        T.check("scan: DELETE never", !Judge.scanCandidate("DELETE", "/api/data/1", true, true));
        T.check("scan: OPTIONS never", !Judge.scanCandidate("OPTIONS", "/api/data", true, true));
        T.check("scan: static file skipped", !Judge.scanCandidate("GET", "/static/app.js", true, true));

        // ---- descriptive name
        T.check("name has brand and description", ScopeMatrixExtension.NAME.startsWith("ScopeMatrix \u2013 ")
                && ScopeMatrixExtension.NAME.contains("OAuth Token"));
        T.eq("tab keeps the brand", "ScopeMatrix", ScopeMatrixExtension.TAB);

        // ---- read-only scope judgement
        T.check("read is read-only", Judge.readOnlyScope(List.of("read")));
        T.check("orders:read + openid is read-only", Judge.readOnlyScope(List.of("orders:read", "openid")));
        T.check("Data.Read is read-only", Judge.readOnlyScope(List.of("api://x/Data.Read")));
        T.check("read write is not read-only", !Judge.readOnlyScope(List.of("read", "write")));
        T.check("orders:write is not read-only", !Judge.readOnlyScope(List.of("orders:write")));
        T.check("unknown scope is not judged read-only", !Judge.readOnlyScope(List.of("orders")));
        T.check("empty scope is not read-only", !Judge.readOnlyScope(List.of()));
        T.check("posts:read is read-only (no false write word)", Judge.readOnlyScope(List.of("posts:read")));

        // ---- flags
        Token owner = ts.get(0);
        List<String> aud = List.of("api");
        T.check("owner never flagged", Judge.flags(owner, owner, aud, List.of(), "POST", now, 60).isEmpty());
        T.check("readonly on GET: no flag", Judge.flags(ts.get(1), owner, aud, List.of(), "GET", now, 60).isEmpty());
        T.eq("readonly on POST: READONLY_WRITE", List.of(Judge.Flag.READONLY_WRITE), Judge.flags(ts.get(1), owner, aud, List.of(), "POST", now, 60));
        T.check("expired flagged", Judge.flags(ts.get(2), owner, aud, List.of(), "GET", now, 60).contains(Judge.Flag.EXPIRED));
        Token other = Token.parse("[o]\nAuthorization: Bearer " + jwt("{\"scope\":\"read write\",\"aud\":\"other-api\",\"azp\":\"other\"}") + "\n").get(0);
        other.owner = false;
        T.check("other audience flagged", Judge.flags(other, owner, aud, List.of(), "GET", now, 60).contains(Judge.Flag.OTHER_AUDIENCE));
        T.check("client not judged without allow-list", !Judge.flags(other, owner, aud, List.of(), "GET", now, 60).contains(Judge.Flag.OTHER_CLIENT));
        T.check("client judged with allow-list", Judge.flags(other, owner, aud, List.of("web"), "GET", now, 60).contains(Judge.Flag.OTHER_CLIENT));
        T.check("audience overlap is fine", Judge.flags(ts.get(1), owner, aud, List.of(), "GET", now, 60).isEmpty());
        Token tenant = Token.parse("[t]\nAuthorization: Bearer x\n@iss https://other-idp\n@aud api\n").get(0);
        tenant.owner = false;
        T.check("other issuer flagged", Judge.flags(tenant, owner, aud, List.of(), "GET", now, 60).contains(Judge.Flag.OTHER_ISSUER));
        T.eq("expect-reject token flagged on its own", List.of(Judge.Flag.EXPECTED_REJECT),
                Judge.flags(ts.get(3), owner, List.of("partner-api"), List.of(), "GET", now, 60));
        T.check("expect-reject is not High", !Judge.Flag.EXPECTED_REJECT.high && Judge.Flag.EXPIRED.high);
        Token justExpired = Token.parse("[e]\nA: b\n@exp " + (now - 30) + "\n").get(0);
        justExpired.owner = false;
        T.check("clock skew tolerates a just-expired token", Judge.flags(justExpired, owner, aud, List.of(), "GET", now, 60).isEmpty());
        T.check("without skew it is expired", Judge.flags(justExpired, owner, aud, List.of(), "GET", now, 0).contains(Judge.Flag.EXPIRED));

        // ---- cell classification
        Judge.Resp o = new Judge.Resp(200, "{\"items\":[{\"id\":1,\"name\":\"alpha\"},{\"id\":2,\"name\":\"beta\"}]}", null, null);
        Judge.Resp n = new Judge.Resp(401, "{\"error\":\"unauthorized\"}", "Bearer", null);
        T.check("baseline usable", Judge.baseline(o, n, 0.85) == null);
        T.check("baseline: owner refused -> unusable", Judge.baseline(new Judge.Resp(403, "no", null, null), n, 0.85) != null);
        T.check("baseline: no token also works -> unusable", Judge.baseline(o, o, 0.85) != null);
        T.check("baseline: no-token login redirect is usable",
                Judge.baseline(o, new Judge.Resp(302, "", null, "/login?next=/api"), 0.85) == null);
        T.eq("same response -> ACCEPTED", Judge.Cell.ACCEPTED, Judge.classify(o, n, o, 0.85).cell());
        T.eq("401 -> REJECTED", Judge.Cell.REJECTED, Judge.classify(o, n, new Judge.Resp(401, "x", null, null), 0.85).cell());
        T.eq("403 -> REJECTED", Judge.Cell.REJECTED, Judge.classify(o, n, new Judge.Resp(403, "{\"error\":\"insufficient_scope\"}", null, null), 0.85).cell());
        T.eq("200 with invalid_token body -> REJECTED", Judge.Cell.REJECTED,
                Judge.classify(o, n, new Judge.Resp(200, "{\"error\":\"invalid_token\"}", null, null), 0.85).cell());
        T.eq("WWW-Authenticate error -> REJECTED", Judge.Cell.REJECTED,
                Judge.classify(o, n, new Judge.Resp(400, "bad", "Bearer error=\"invalid_token\"", null), 0.85).cell());
        T.eq("redirect to login -> REJECTED", Judge.Cell.REJECTED,
                Judge.classify(o, n, new Judge.Resp(302, "", null, "https://idp/authorize?x"), 0.85).cell());
        T.eq("200 with different data -> UNKNOWN", Judge.Cell.UNKNOWN,
                Judge.classify(o, n, new Judge.Resp(200, "{\"items\":[]}", null, null), 0.85).cell());
        T.eq("500 -> UNKNOWN", Judge.Cell.UNKNOWN, Judge.classify(o, n, new Judge.Resp(500, "oops", null, null), 0.85).cell());
        T.eq("no response -> UNKNOWN", Judge.Cell.UNKNOWN, Judge.classify(o, n, new Judge.Resp(-1, "", null, null), 0.85).cell());
        Judge.Resp ownerWithWord = new Judge.Resp(200, "{\"fields\":[\"forbidden_words\"],\"items\":[1,2,3]}", null, null);
        T.eq("auth word also in owner body is not a rejection", Judge.Cell.ACCEPTED,
                Judge.classify(ownerWithWord, n, ownerWithWord, 0.85).cell());
        T.eq("same as no-token 404 -> REJECTED", Judge.Cell.REJECTED,
                Judge.classify(o, new Judge.Resp(404, "{\"msg\":\"not here\"}", null, null), new Judge.Resp(404, "{\"msg\":\"not here\"}", null, null), 0.85).cell());

        // ---- Proxy history selection
        T.check("GET with token, 200 -> candidate", Judge.historyCandidate("GET", "/api/data", 200, true, false));
        T.check("no token -> not a candidate", !Judge.historyCandidate("GET", "/api/data", 200, false, false));
        T.check("404 -> not a candidate", !Judge.historyCandidate("GET", "/api/data", 404, true, false));
        T.check("static file -> not a candidate", !Judge.historyCandidate("GET", "/app.js", 200, true, false));
        T.check("POST excluded by default", !Judge.historyCandidate("POST", "/api/data", 201, true, false));
        T.check("POST included when allowed", Judge.historyCandidate("POST", "/api/data", 201, true, true));
        T.check("DELETE never from history", !Judge.historyCandidate("DELETE", "/api/data/1", 204, true, true));
        T.eq("endpoint key drops the query", "GET http://h/api/x", Judge.endpointKey("get", "http://h/api/x?a=1"));

        // ---- matrix + exports
        Matrix m = new Matrix();
        m.put("GET http://h/api/data", "full", "ACCEPTED (baseline)");
        m.put("GET http://h/api/data", "expired", "ACCEPTED [expired]");
        m.put("GET http://h/api/data", Matrix.NO_TOKEN, "REJECTED (baseline)");
        m.put("POST http://h/api/v2/data", "expired", "REJECTED");
        T.eq("no-token column first", Matrix.NO_TOKEN, m.tokens().get(0));
        T.eq("cell lookup", "ACCEPTED [expired]", m.get("GET http://h/api/data", "expired"));
        T.eq("grid has header + 2 rows", 3, m.grid().size());
        String csv = m.toCsv();
        T.check("csv header", csv.startsWith("Endpoint,(no token),full,expired"));
        T.check("csv has flagged cell", csv.contains("ACCEPTED [expired]"));
        T.eq("csv neutralises formulas", "'=1+1", Matrix.csv("=1+1"));
        T.eq("csv quotes commas", "\"a,b\"", Matrix.csv("a,b"));
        m.put("GET http://h/<script>", "full", "<b>x</b>");
        T.check("html escapes cell text", !m.toHtml("t").contains("<script>") && m.toHtml("t").contains("&lt;script&gt;"));
        T.check("html marks flagged cells", m.toHtml("t").contains("class=\"a\""));
        T.check("markdown escapes pipes", Matrix.md("a|b").equals("a\\|b"));
        T.check("markdown table header", m.toMarkdown("t").contains("| Endpoint | (no token) | full | expired |"));
        m.clear();
        T.check("clear empties the matrix", m.endpoints().isEmpty() && m.tokens().isEmpty());
        Matrix small = new Matrix(3);
        for (int i = 1; i <= 5; i++) small.put("GET http://h/e" + i, "full", "ACCEPTED");
        T.eq("matrix is bounded", 3, small.endpoints().size());
        T.eq("oldest rows dropped first", "GET http://h/e3", small.endpoints().get(0));

        T.done();
    }
}
