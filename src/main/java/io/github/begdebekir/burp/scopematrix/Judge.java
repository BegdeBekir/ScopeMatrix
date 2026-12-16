package io.github.begdebekir.burp.scopematrix;

import io.github.begdebekir.burp.common.Similarity;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The pure decision logic: classify one replayed response against the owner-token and no-token baselines, and
 * decide which ACCEPTED cells are clear enforcement failures judged from the token's own claims.
 */
public final class Judge {
    private Judge() {}

    /** The verdict of one matrix cell. */
    public enum Cell {
        ACCEPTED, REJECTED, UNKNOWN
    }

    /** The parts of a response the judge needs (kept small and offline-testable). */
    public record Resp(int status, String body, String wwwAuthenticate, String location) {
        public Resp {
            body = body == null ? "" : body;
        }

        static Resp of(int status, String body) {
            return new Resp(status, body, null, null);
        }
    }

    /** A cell verdict with the reason shown in the table. */
    public record Decision(Cell cell, double score, String reason) {}

    static final Pattern AUTH_ERROR = Pattern.compile(
            "(?i)(invalid_token|insufficient_scope|invalid_grant|invalid_client|unauthori[sz]ed|forbidden|access[ _-]denied"
                    + "|not authori[sz]ed|authentication required|token (?:has )?expired|expired token|jwt expired"
                    + "|invalid (?:access |bearer )?token|missing (?:bearer |access )?token|audience|permission denied)");
    static final Pattern LOGIN_REDIRECT = Pattern.compile("(?i)(login|signin|sign-in|logon|/auth|/oauth|authorize|sso)");

    // ------------------------------------------------------------------ classification

    static boolean success(int s) {
        return s >= 200 && s < 300;
    }

    static boolean authStatus(int s) {
        return s == 401 || s == 403 || s == 407 || s == 419 || s == 440;
    }

    /** An auth-error marker in this body that the owner's body does not also contain. */
    static boolean authErrorBody(String body, String ownerBody) {
        String b = head(body);
        if (!AUTH_ERROR.matcher(b).find()) return false;
        return !AUTH_ERROR.matcher(head(ownerBody)).find();
    }

    private static String head(String s) {
        return s == null ? "" : s.length() > 8192 ? s.substring(0, 8192) : s;
    }

    static boolean wwwAuthError(Resp r) {
        String w = r.wwwAuthenticate();
        return w != null && w.toLowerCase(Locale.ROOT).contains("error");
    }

    static boolean loginRedirect(Resp r) {
        return r.status() >= 300 && r.status() < 400 && r.location() != null && LOGIN_REDIRECT.matcher(r.location()).find();
    }

    /** Explicit signs that the request was refused for authentication / authorization reasons. */
    static boolean rejectedSignal(Resp r, Resp owner) {
        return authStatus(r.status()) || wwwAuthError(r) || loginRedirect(r) || authErrorBody(r.body(), owner.body());
    }

    /**
     * Is the endpoint usable for the test? The owner token must succeed and the no-token request must be refused or
     * at least look different. Returns null when usable, otherwise the reason.
     */
    public static String baseline(Resp owner, Resp none, double threshold) {
        if (owner == null || owner.status() <= 0) return "no response to the owner token";
        if (!success(owner.status()))
            return "the owner token is not accepted here (status " + owner.status() + ") - pick a request the owner token can perform";
        if (rejectedSignal(owner, owner)) return "the owner token's own response looks like an auth error";
        if (none == null || none.status() <= 0) return null;
        if (rejectedSignal(none, owner)) return null;
        if (success(none.status()) && Similarity.score(owner.body(), none.body()) >= threshold)
            return "the endpoint answers the same without any token - it does not require a token, so there is nothing to enforce";
        return null;
    }

    /** Classify one replayed response. */
    public static Decision classify(Resp owner, Resp none, Resp r, double threshold) {
        if (r == null || r.status() <= 0) return new Decision(Cell.UNKNOWN, 0, "no response");
        double sOwner = Similarity.score(owner.body(), r.body());
        if (authStatus(r.status())) return new Decision(Cell.REJECTED, sOwner, "status " + r.status());
        if (wwwAuthError(r)) return new Decision(Cell.REJECTED, sOwner, "WWW-Authenticate error");
        if (loginRedirect(r)) return new Decision(Cell.REJECTED, sOwner, "redirect to login");
        if (authErrorBody(r.body(), owner.body())) return new Decision(Cell.REJECTED, sOwner, "auth error in the body (status " + r.status() + ")");
        double sNone = none == null ? 0 : Similarity.score(none.body(), r.body());
        boolean noneRefused = none != null && none.status() > 0 && !success(none.status());
        if (noneRefused && r.status() == none.status() && sNone >= threshold && sNone > sOwner)
            return new Decision(Cell.REJECTED, sOwner, "same response as without a token (status " + r.status() + ")");
        if (r.status() / 100 == owner.status() / 100 && success(r.status())) {
            if (sOwner >= threshold) return new Decision(Cell.ACCEPTED, sOwner, "same status class and response as the owner token");
            if (none != null && sOwner >= sNone + 0.25 && sOwner >= 0.5)
                return new Decision(Cell.ACCEPTED, sOwner, "same status class; response closer to the owner's than to the no-token one");
            return new Decision(Cell.UNKNOWN, sOwner, "success status but a different response (filtered data?)");
        }
        return new Decision(Cell.UNKNOWN, sOwner, "status " + r.status() + " differs from the owner's " + owner.status());
    }

    // ------------------------------------------------------------------ flags (the clear cases)

    /** Why an ACCEPTED cell is a finding, judged from the token's own claims. */
    public enum Flag {
        EXPIRED("expired token accepted", "Expired OAuth access token accepted", true),
        OTHER_AUDIENCE("token for another audience accepted", "OAuth access token for another audience accepted", true),
        OTHER_CLIENT("token of a non-allowed client accepted", "OAuth access token of another client accepted", true),
        OTHER_ISSUER("token from another issuer / tenant accepted", "OAuth access token from another issuer or tenant accepted", true),
        READONLY_WRITE("read-only scope token accepted on a write", "Read-only scope OAuth token accepted on a write", true),
        EXPECTED_REJECT("token marked @expect reject was accepted", "OAuth access token accepted against expectation", false);

        public final String label;
        public final String issueName;
        public final boolean high;

        Flag(String label, String issueName, boolean high) {
            this.label = label;
            this.issueName = issueName;
            this.high = high;
        }

        public String shortName() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }
    }

    static final java.util.Set<String> WRITE_WORDS = java.util.Set.of(
            "write", "writes", "admin", "manage", "modify", "edit", "create", "update", "delete", "full", "all", "owner",
            "rw", "readwrite", "*", "superuser", "root");
    static final java.util.Set<String> READ_WORDS = java.util.Set.of(
            "read", "reads", "view", "get", "list", "ro", "readonly", "query", "search");
    static final List<String> IDENTITY_SCOPES = List.of("openid", "profile", "email", "offline_access", "phone", "address");

    /** The token's scope is non-empty and read-only: every scope (identity scopes aside) has a read word
     *  ({@code read}, {@code orders:read}, {@code Data.Read}…) and none has a write word. */
    public static boolean readOnlyScope(Collection<String> scopes) {
        if (scopes == null || scopes.isEmpty()) return false;
        boolean anyRead = false;
        for (String s : scopes) {
            String l = s.toLowerCase(Locale.ROOT).trim();
            if (IDENTITY_SCOPES.contains(l)) continue;
            boolean read = false;
            for (String part : l.split("[^a-z0-9*]+")) {
                if (WRITE_WORDS.contains(part)) return false;
                if (READ_WORDS.contains(part)) read = true;
            }
            if (!read) return false;   // an unknown scope: cannot say the token is read-only
            anyRead = true;
        }
        return anyRead;
    }

    public static boolean isWrite(String method) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return m.equals("POST") || m.equals("PUT") || m.equals("PATCH") || m.equals("DELETE");
    }

    /**
     * The clear enforcement failures an ACCEPTED cell represents for {@code t}.
     *
     * @param resourceAud    the API's audience(s): the setting, else the owner token's {@code aud}
     * @param allowedClients optional allow-list of client ids; empty = client differences are not judged
     */
    public static List<Flag> flags(Token t, Token owner, Collection<String> resourceAud, Collection<String> allowedClients,
                                   String method, long nowSec, long skewSec) {
        List<Flag> out = new ArrayList<>();
        if (t == null || t.owner) return out;
        if (t.isExpired(nowSec, skewSec)) out.add(Flag.EXPIRED);
        if (!t.aud.isEmpty() && resourceAud != null && !resourceAud.isEmpty() && disjoint(t.aud, resourceAud))
            out.add(Flag.OTHER_AUDIENCE);
        if (t.client != null && allowedClients != null && !allowedClients.isEmpty() && !containsIgnoreCase(allowedClients, t.client))
            out.add(Flag.OTHER_CLIENT);
        if (owner != null && ((t.iss != null && owner.iss != null && !t.iss.equals(owner.iss))
                || (t.tenant != null && owner.tenant != null && !t.tenant.equals(owner.tenant))))
            out.add(Flag.OTHER_ISSUER);
        if (isWrite(method) && readOnlyScope(t.scopes)) out.add(Flag.READONLY_WRITE);
        if (t.expectReject && out.isEmpty()) out.add(Flag.EXPECTED_REJECT);
        return out;
    }

    static boolean disjoint(Collection<String> a, Collection<String> b) {
        for (String x : a) if (containsIgnoreCase(b, x)) return false;
        return true;
    }

    static boolean containsIgnoreCase(Collection<String> c, String v) {
        for (String x : c) if (x != null && x.trim().equalsIgnoreCase(v.trim())) return true;
        return false;
    }

    // ------------------------------------------------------------------ Proxy-history selection

    private static final Pattern STATIC = Pattern.compile("(?i)\\.(png|jpe?g|gif|svg|ico|webp|css|js|map|woff2?|ttf|eot|mp4|mp3|pdf|zip)$");

    /**
     * Should a Proxy-history entry be included in a batch matrix? It must carry one of the token headers, have been
     * successful, not be a static file, and be a read unless writes were explicitly allowed (DELETE never is).
     */
    public static boolean historyCandidate(String method, String pathWithoutQuery, int status, boolean carriesToken,
                                           boolean includeWrites) {
        if (!carriesToken || !success(status)) return false;
        if (pathWithoutQuery != null && STATIC.matcher(pathWithoutQuery).find()) return false;
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        if (m.equals("DELETE")) return false;
        if (m.equals("OPTIONS") || m.equals("HEAD") || m.equals("CONNECT") || m.equals("TRACE")) return false;
        return !isWrite(m) || includeWrites;
    }

    /**
     * Should Burp's active scanner run the matrix on this base request? Only when it carries one of the token headers
     * (an authenticated API call), is not a static file, and is a read, unless writes were explicitly allowed.
     * DELETE and other non-read verbs are never replayed by the scanner.
     */
    public static boolean scanCandidate(String method, String pathWithoutQuery, boolean carriesToken, boolean includeWrites) {
        if (!carriesToken) return false;
        if (pathWithoutQuery != null && STATIC.matcher(pathWithoutQuery).find()) return false;
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        if (m.equals("GET")) return true;
        if (m.equals("POST") || m.equals("PUT") || m.equals("PATCH")) return includeWrites;
        return false;
    }

    /**
     * Problem with the "Write read-back path" setting, or null when it is usable: blank (= the same path), an
     * absolute path starting with {@code /}, or an http(s) URL.
     */
    public static String readBackProblem(String v) {
        if (v == null || v.isBlank()) return null;
        String s = v.trim();
        if (s.chars().anyMatch(Character::isWhitespace)) return "the read-back path must not contain spaces";
        if (s.startsWith("/")) return null;
        String l = s.toLowerCase(Locale.ROOT);
        if (l.startsWith("http://") || l.startsWith("https://")) {
            String rest = s.substring(s.indexOf("://") + 3);
            return rest.isEmpty() || rest.startsWith("/") ? "the read-back URL has no host" : null;
        }
        return "the read-back path must start with / or be an http(s) URL";
    }

    /** Matrix row key: method + URL without the query string. */
    public static String endpointKey(String method, String url) {
        String u = url == null ? "" : url;
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        return (method == null ? "" : method.toUpperCase(Locale.ROOT)) + " " + u;
    }
}
