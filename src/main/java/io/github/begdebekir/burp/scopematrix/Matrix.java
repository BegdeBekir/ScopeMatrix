package io.github.begdebekir.burp.scopematrix;

import io.github.begdebekir.burp.common.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The token × endpoint matrix: one row per endpoint (method + URL), one column per token, each cell the verdict
 * text ({@code ACCEPTED}, {@code REJECTED}, {@code UNKNOWN}, {@code ACCEPTED [expired]}…). Thread-safe; exports to
 * CSV, Markdown and HTML (all cell text escaped). Holds only short strings and at most {@link #MAX_ENDPOINTS} rows.
 */
public final class Matrix {
    public static final String NO_TOKEN = "(no token)";
    /** Upper bound on endpoints kept in memory (active scans can feed many); the oldest rows are dropped first. */
    public static final int MAX_ENDPOINTS = 5000;
    private final int maxEndpoints;
    private final List<String> tokens = new ArrayList<>();
    private final Map<String, Map<String, String>> rows;

    public Matrix() {
        this(MAX_ENDPOINTS);
    }

    Matrix(int maxEndpoints) {
        this.maxEndpoints = Math.max(1, maxEndpoints);
        this.rows = new LinkedHashMap<>() {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Map<String, String>> eldest) {
                return size() > Matrix.this.maxEndpoints;
            }
        };
    }

    public synchronized void put(String endpoint, String token, String cell) {
        if (!tokens.contains(token)) {
            if (NO_TOKEN.equals(token)) tokens.add(0, token);
            else tokens.add(token);
        }
        rows.computeIfAbsent(endpoint, k -> new LinkedHashMap<>()).put(token, cell);
    }

    public synchronized void clear() {
        tokens.clear();
        rows.clear();
    }

    public synchronized String get(String endpoint, String token) {
        Map<String, String> r = rows.get(endpoint);
        return r == null ? null : r.get(token);
    }

    public synchronized List<String> tokens() {
        return new ArrayList<>(tokens);
    }

    public synchronized List<String> endpoints() {
        return new ArrayList<>(rows.keySet());
    }

    /** Header row + data rows, for the Swing table and the exporters. */
    public synchronized List<String[]> grid() {
        List<String[]> out = new ArrayList<>();
        String[] head = new String[tokens.size() + 1];
        head[0] = "Endpoint";
        for (int i = 0; i < tokens.size(); i++) head[i + 1] = tokens.get(i);
        out.add(head);
        for (Map.Entry<String, Map<String, String>> e : rows.entrySet()) {
            String[] r = new String[tokens.size() + 1];
            r[0] = e.getKey();
            for (int i = 0; i < tokens.size(); i++) {
                String v = e.getValue().get(tokens.get(i));
                r[i + 1] = v == null ? "" : v;
            }
            out.add(r);
        }
        return out;
    }

    public String toCsv() {
        StringBuilder sb = new StringBuilder();
        for (String[] r : grid()) {
            for (int i = 0; i < r.length; i++) sb.append(i == 0 ? "" : ",").append(csv(r[i]));
            sb.append("\r\n");
        }
        return sb.toString();
    }

    static String csv(String v) {
        String s = v == null ? "" : v;
        // neutralise spreadsheet formulas in values that came from HTTP traffic
        if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) s = "\"" + s.replace("\"", "\"\"") + "\"";
        return s;
    }

    public String toMarkdown(String title) {
        List<String[]> g = grid();
        StringBuilder sb = new StringBuilder("# ").append(md(title)).append("\n\n");
        sb.append(legend()).append("\n\n");
        for (int r = 0; r < g.size(); r++) {
            sb.append('|');
            for (String c : g.get(r)) sb.append(' ').append(md(c)).append(" |");
            sb.append('\n');
            if (r == 0) {
                sb.append('|');
                for (int i = 0; i < g.get(0).length; i++) sb.append("---|");
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    static String md(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\r", " ").replace("\n", " ");
    }

    public String toHtml(String title) {
        List<String[]> g = grid();
        StringBuilder sb = new StringBuilder("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
                .append(Text.html(title)).append("</title><style>body{font-family:sans-serif}table{border-collapse:collapse}"
                        + "td,th{border:1px solid #999;padding:4px 8px;font-size:13px}.a{background:#fbb}.r{background:#cfc}"
                        + ".u{background:#ffe9a8}.b{background:#eee}</style></head><body><h1>")
                .append(Text.html(title)).append("</h1><p>").append(Text.html(legend())).append("</p><table>");
        for (int r = 0; r < g.size(); r++) {
            sb.append("<tr>");
            for (int i = 0; i < g.get(r).length; i++) {
                String c = g.get(r)[i];
                if (r == 0) { sb.append("<th>").append(Text.html(c)).append("</th>"); continue; }
                String cls = i == 0 ? "" : cssClass(c);
                sb.append("<td").append(cls.isEmpty() ? "" : " class=\"" + cls + "\"").append('>').append(Text.html(c)).append("</td>");
            }
            sb.append("</tr>");
        }
        return sb.append("</table></body></html>").toString();
    }

    static String cssClass(String cell) {
        if (cell == null || cell.isEmpty()) return "";
        if (cell.contains("baseline")) return "b";
        if (cell.startsWith("ACCEPTED [")) return "a";
        if (cell.startsWith("REJECTED")) return "r";
        if (cell.startsWith("UNKNOWN") || cell.startsWith("UNUSABLE")) return "u";
        return "";
    }

    static String legend() {
        return "ACCEPTED = the API treated the token like the owner token; REJECTED = 401/403 or an auth error; "
                + "ACCEPTED [flag] = accepted although the token's own claims say it must not be (expired, other audience/client/issuer, "
                + "read-only scope on a write).";
    }
}
