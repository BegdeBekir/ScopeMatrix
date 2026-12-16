package io.github.begdebekir.burp.scopematrix;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ScopeMatrix — does the API actually enforce the scope, audience, client, issuer and expiry of an OAuth 2.0
 * access token?
 *
 * <p>The tester defines several tokens (the owner's full token, a read-only token, a token for another audience or
 * client, an expired token, a token from another tenant…). For each chosen API request ScopeMatrix first proves the
 * endpoint is usable (the owner token succeeds, no token fails), then replays it with every token and classifies each
 * cell ACCEPTED / REJECTED / UNKNOWN against those two baselines. The result is a token × endpoint matrix; an ACCEPTED
 * cell is flagged automatically when the token's own claims say it must not be accepted there.</p>
 *
 * <p>The same engine ({@link Run}) serves the context-menu action, the Proxy-history batch and an active scan check:
 * once at least two tokens are configured, Burp's scanner (Professional) builds the matrix row for each audited
 * request that carries one of the token headers. The scanner only replays GET requests unless the tester opted in to
 * POST/PUT/PATCH, and never replays DELETE.</p>
 */
public class ScopeMatrixExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab and log prefixes keep the short name. */
    static final String NAME = "ScopeMatrix \u2013 OAuth Token Scope Enforcement Tester";
    static final String TAB = "ScopeMatrix";
    static final String TOKENS_KEY = "sm.tokens";

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final Matrix matrix = new Matrix();
    private volatile DefaultTableModel matrixModel;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger endpointsDone = new AtomicInteger();
    private final AtomicInteger errors = new AtomicInteger();
    private final AtomicBoolean stop = new AtomicBoolean();
    private volatile boolean unloaded;
    /** True once the tab is built and {@link #current} holds the real settings (guards the save on unload). */
    private volatile boolean uiReady;
    /** Latest settings snapshot, refreshed on the EDT whenever a field changes; read by the scan check and the menu. */
    private volatile Settings current = Settings.DEFAULTS;

    private JTextArea tokens;
    private JTextArea tokenInfo;
    private JTextField apiAudience;
    private JTextField allowedClients;
    private JTextField extraStrip;
    private JTextField readBackPath;
    private JSpinner threshold;
    private JSpinner delayMs;
    private JSpinner clockSkew;
    private JSpinner maxEndpoints;
    private JCheckBox confirmWrites;
    private JCheckBox includeDeletes;
    private JCheckBox historyWrites;
    private JCheckBox inScopeOnly;
    private JCheckBox reportIssues;
    private JCheckBox activeScan;
    private JLabel stats;
    private JLabel status;
    private JLabel tokenProblem;
    private JLabel settingsProblem;

    /**
     * An immutable copy of every setting, read from the Swing components on the EDT only. Worker, scanner and unload
     * threads receive this snapshot and never touch a Swing component.
     */
    record Settings(String tokensText, List<Token> tokens, List<String> apiAud, List<String> clients, List<String> extraStrip,
                    String readBack, double threshold, int delay, long skew, int max, boolean confirmWrites,
                    boolean includeDeletes, boolean historyWrites, boolean inScopeOnly, boolean reportIssues,
                    boolean activeScan) {
        static final Settings DEFAULTS = new Settings("", List.of(), List.of(), List.of(), List.of("Authorization"), "",
                0.85, 0, 60, 50, false, false, false, true, true, true);

        Token owner() {
            for (Token t : tokens) if (t.owner) return t;
            return null;
        }

        /** At least the owner token and one other token, and the owner carries a credential header. */
        boolean configured() {
            Token o = owner();
            return tokens.size() >= 2 && o != null && !o.headers.isEmpty();
        }

        /** Header names that carry a token (plus the extra headers to strip). */
        Set<String> tokenHeaders() {
            Set<String> names = new LinkedHashSet<>(Token.headerNames(tokens));
            names.addAll(extraStrip);
            return names;
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "scopematrix", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.extension().registerUnloadingHandler(() -> {
            unloaded = true;
            stop.set(true);
            try {
                if (uiReady) saveTokens(current.tokensText());
                ResultsTable t = table;
                if (t != null) t.saveNow();
            } catch (RuntimeException t) {
                api.logging().logToError(TAB + ": could not save the tokens / results on unload: " + t, t);
            }
            if (pool != null) pool.shutdownNow();
            matrix.clear();
        });
        api.logging().logToOutput(NAME + " loaded - define tokens in the ScopeMatrix tab, then right-click an API request "
                + "and choose \"ScopeMatrix: build token matrix\". Once two tokens are set, active scans also build the "
                + "matrix row of each audited request that carries a token header (GET only unless writes are allowed; never DELETE).");
    }

    // ------------------------------------------------------------------ UI

    private static final String TEMPLATE =
            "# One [name] block per token. Header lines carry the token; @ lines add or override claims.\n"
                    + "# The block marked @owner (or the first block) is the owner's full token used as the baseline.\n"
                    + "# JWT claims (scope/scp, aud, azp/client_id, iss, tid, exp) are decoded automatically.\n"
                    + "# [full]\n# @owner\n# Authorization: Bearer eyJ...\n"
                    + "# [readonly]\n# Authorization: Bearer eyJ...\n"
                    + "# [partner-key]\n# X-Api-Key: 9f3c...\n# @aud partner-api\n# @scope read\n# @expect reject\n";

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        tokens = Ui.area(9, loadTokens(), mono);
        tokenInfo = Ui.area(9, "", mono);
        tokenInfo.setEditable(false);
        apiAudience = new JTextField(Ui.pref(api, "sm.aud", ""), 30);
        apiAudience.setToolTipText("The audience (aud) this API should require. Blank = the owner token's aud.");
        allowedClients = new JTextField(Ui.pref(api, "sm.clients", ""), 30);
        allowedClients.setToolTipText("Optional comma-separated client ids allowed to call this API. Blank = client ids are not judged "
                + "(several front-ends may legitimately share an API).");
        extraStrip = new JTextField(Ui.pref(api, "sm.strip", "Authorization"), 30);
        extraStrip.setToolTipText("Headers removed for the no-token baseline and before each token is applied, in addition to "
                + "the headers your tokens use.");
        readBackPath = new JTextField(Ui.pref(api, "sm.readback", ""), 30);
        readBackPath.setToolTipText("Optional path the write confirmation reads (as the owner). Blank = GET the same path.");
        threshold = new JSpinner(new SpinnerNumberModel(parseDouble(Ui.pref(api, "sm.threshold", "0.85"), 0.85), 0.5, 1.0, 0.05));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.delay", "0"), 0), 0, 10000, 50));
        clockSkew = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.skew", "60"), 60), 0, 86400, 30));
        maxEndpoints = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.max", "50"), 50), 1, 1000, 10));
        confirmWrites = new JCheckBox("Confirm accepted writes with an owner read-back", Ui.prefBool(api, "sm.confirm", false));
        includeDeletes = new JCheckBox("Allow replaying DELETE requests", Ui.prefBool(api, "sm.del", false));
        historyWrites = new JCheckBox("Include POST/PUT/PATCH in Proxy-history runs and active scans", Ui.prefBool(api, "sm.histwrites", false));
        historyWrites.setToolTipText("Off: batch runs and Burp's active scanner replay GET requests only. DELETE is never replayed by either.");
        inScopeOnly = new JCheckBox("Only in-scope requests", Ui.prefBool(api, "sm.scope", true));
        reportIssues = new JCheckBox("Report flagged cells as Burp issues", Ui.prefBool(api, "sm.issues", true));
        activeScan = new JCheckBox("Run during active scans (Professional)", Ui.prefBool(api, "sm.scan", true));
        activeScan.setToolTipText("When at least two tokens are set, Burp's active scanner builds the matrix row of each audited "
                + "request that carries a token header.");
        stats = new JLabel(statsText());
        status = Ui.plainLabel(" ");
        tokenProblem = Ui.plainLabel(" ");
        tokenProblem.setForeground(ERROR_RED);
        settingsProblem = Ui.plainLabel(" ");
        settingsProblem.setForeground(ERROR_RED);

        JButton parse = Ui.button("Parse tokens", e -> { refreshSettings(); tokenInfo.setText(describeTokens()); });
        JButton save = Ui.button("Save settings", e -> { saveSettings(); tokenInfo.setText(describeTokens()); });
        JButton history = Ui.button("Run on Proxy history", e -> { saveSettings(); runHistory(snapshot()); });
        history.setToolTipText("Build the matrix for the in-scope API requests in Proxy history that carry one of the owner token's "
                + "headers (reads only, unless writes are allowed; DELETE never). Capped by 'Max endpoints'.");
        JButton stopBtn = Ui.button("Stop", e -> { stop.set(true); log("stop requested"); });

        JPanel tokBox = new JPanel(new BorderLayout());
        tokBox.add(Ui.scroll(tokens), BorderLayout.CENTER);
        tokBox.add(tokenProblem, BorderLayout.SOUTH);
        JPanel tokPanel = new JPanel(new GridLayout(1, 2, 6, 0));
        tokPanel.add(Ui.titled("Tokens ([name] blocks; @owner marks the full token)", tokBox));
        tokPanel.add(Ui.titled("Decoded claims", Ui.scroll(tokenInfo)));

        JPanel right = Ui.stack(
                Ui.field("API audience (blank = owner's aud): ", apiAudience),
                Ui.field("Allowed client ids (optional): ", allowedClients),
                Ui.field("Extra headers to strip: ", extraStrip),
                Ui.field("Write read-back path (optional): ", readBackPath),
                Ui.row(new JLabel("Match threshold:"), threshold, new JLabel("Delay (ms):"), delayMs),
                Ui.row(new JLabel("Clock skew (s):"), clockSkew, new JLabel("Max endpoints:"), maxEndpoints),
                Ui.row(confirmWrites, includeDeletes),
                Ui.row(historyWrites),
                Ui.row(inScopeOnly, reportIssues, activeScan),
                Ui.row(parse, save, history, stopBtn),
                settingsProblem,
                Ui.row(stats),
                status);
        JPanel config = new JPanel(new BorderLayout(8, 0));
        config.add(tokPanel, BorderLayout.CENTER);
        config.add(right, BorderLayout.EAST);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Token", "Token claims", "Status", "Match", "Cell", "Flag / reason"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class,
                        String.class, String.class});
        table.persistIn("cells");
        table.setReportTitle("ScopeMatrix - OAuth token enforcement");
        table.setColumnWidths(40, 60, 330, 100, 220, 60, 55, 170, 330);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Cells (evidence)", table);
        tabs.addTab("Matrix", buildMatrixPanel());

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ScopeMatrix - is the OAuth token's scope / audience / client / expiry enforced?",
                "Replays API requests with each token and builds a token &times; endpoint matrix. "
                        + "<b>ACCEPTED [flag]</b> = accepted although the token's own claims say it must not be "
                        + "(expired, another audience/client/issuer, read-only scope on a write)."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, tabs);
        split.setResizeWeight(0.3);
        JPanel root = new JPanel(new BorderLayout());
        root.add(split, BorderLayout.CENTER);
        installListeners();
        refreshSettings();
        uiReady = true;
        tokenInfo.setText(describeTokens());
        // rows restored from the project are added through invokeLater; rebuild the matrix after them
        SwingUtilities.invokeLater(this::rebuildMatrixFromRows);
        return root;
    }

    static final Color ERROR_RED = new Color(0xC0, 0x30, 0x30);

    /** Every field change refreshes the settings snapshot and the inline validation. Runs on the EDT. */
    private void installListeners() {
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { refreshSettings(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { refreshSettings(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { refreshSettings(); }
        };
        for (javax.swing.text.JTextComponent c : new javax.swing.text.JTextComponent[]{tokens, apiAudience, allowedClients, extraStrip, readBackPath})
            c.getDocument().addDocumentListener(dl);
        for (JCheckBox b : new JCheckBox[]{confirmWrites, includeDeletes, historyWrites, inScopeOnly, reportIssues, activeScan})
            b.addItemListener(e -> refreshSettings());
        for (JSpinner sp : new JSpinner[]{threshold, delayMs, clockSkew, maxEndpoints})
            sp.addChangeListener(e -> refreshSettings());
    }

    /** Re-reads the settings into {@link #current} and shows what is malformed next to the fields. Must run on the EDT. */
    private void refreshSettings() {
        current = snapshot();
        showProblems();
    }

    /** Inline validation of the token box and the other free-text settings. Must run on the EDT. */
    private void showProblems() {
        List<String> tp = Token.problems(tokens.getText());
        tokenProblem.setText(tp.isEmpty() ? " " : "Tokens: " + summarize(tp));
        List<String> sp = settingsProblems(extraStrip.getText(), readBackPath.getText(), confirmWrites.isSelected());
        settingsProblem.setText(sp.isEmpty() ? " " : summarize(sp));
    }

    private static String summarize(List<String> problems) {
        int shown = Math.min(3, problems.size());
        String s = String.join("; ", problems.subList(0, shown));
        return problems.size() > shown ? s + " (+" + (problems.size() - shown) + " more)" : s;
    }

    /** Problems of the header list and the read-back path; empty when both are usable. */
    static List<String> settingsProblems(String strip, String readBack, boolean confirmWrites) {
        List<String> out = new ArrayList<>();
        for (String h : list(strip)) {
            String bad = Token.headerNameProblem(h);
            if (bad != null) out.add("Extra headers to strip: " + bad);
        }
        String rb = Judge.readBackProblem(readBack);
        if (rb != null) out.add("Write read-back path: " + rb + (confirmWrites ? " - the write confirmation will be skipped" : ""));
        return out;
    }

    private JComponent buildMatrixPanel() {
        matrixModel = new DefaultTableModel() {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable mt = new JTable(matrixModel);
        mt.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                putClientProperty("html.disable", Boolean.TRUE);   // cell text includes URLs from traffic
                Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                if (!sel) {
                    String s = v == null ? "" : v.toString();
                    String cls = col == 0 ? "" : Matrix.cssClass(s);
                    c.setBackground(switch (cls) {
                        case "a" -> blend(t.getBackground(), ResultsTable.RED);
                        case "r" -> blend(t.getBackground(), ResultsTable.GREEN);
                        case "u" -> blend(t.getBackground(), ResultsTable.YELLOW);
                        default -> t.getBackground();
                    });
                }
                return c;
            }
        };
        mt.setDefaultRenderer(Object.class, r);
        JButton export = Ui.button("Export matrix...", e -> chooseMatrixExport(mt));
        export.setToolTipText("CSV, Markdown (.md) or HTML (.html), chosen by the file name.");
        JButton clear = Ui.button("Clear matrix", e -> { matrix.clear(); refreshMatrix(); });
        JPanel p = new JPanel(new BorderLayout());
        p.add(Ui.row(export, clear, new JLabel("Rows = endpoints, columns = tokens. Evidence is in the Cells tab.")), BorderLayout.NORTH);
        p.add(new JScrollPane(mt), BorderLayout.CENTER);
        return p;
    }

    private static Color blend(Color base, Color overlay) {
        float a = overlay.getAlpha() / 255f;
        return new Color(
                Math.round(base.getRed() * (1 - a) + overlay.getRed() * a),
                Math.round(base.getGreen() * (1 - a) + overlay.getGreen() * a),
                Math.round(base.getBlue() * (1 - a) + overlay.getBlue() * a));
    }

    private void refreshMatrix() {
        Ui.later(() -> {
            DefaultTableModel mm = matrixModel;
            if (mm == null) return;
            List<String[]> g = matrix.grid();
            Object[][] data = new Object[g.size() - 1][];
            for (int i = 1; i < g.size(); i++) data[i - 1] = g.get(i);
            mm.setDataVector(data, g.get(0));
        });
    }

    /** Rebuild the matrix from the cell rows (after a project reload). */
    void rebuildMatrixFromRows() {
        ResultsTable rt = table;
        if (rt == null) return;
        for (ResultsTable.Row r : rt.rows()) {
            Object m = r.value(1), u = r.value(2), t = r.value(3), c = r.value(7);
            if (m == null || u == null || t == null || c == null) continue;
            matrix.put(Judge.endpointKey(m.toString(), u.toString()), t.toString(), c.toString());
        }
        refreshMatrix();
    }

    private void chooseMatrixExport(Component from) {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("scopematrix.html"));
        if (fc.showSaveDialog(Ui.parent(api, from)) != JFileChooser.APPROVE_OPTION) return;
        try {
            exportMatrix(fc.getSelectedFile());
        } catch (java.io.IOException | RuntimeException ex) {
            api.logging().logToError(TAB + ": matrix export to " + fc.getSelectedFile() + " failed: " + ex, ex);
            JOptionPane.showMessageDialog(Ui.parent(api, from), "Export failed: " + ex.getMessage());
        }
    }

    /** Write the matrix as CSV, Markdown or HTML depending on the file extension. */
    void exportMatrix(File f) throws java.io.IOException {
        String n = f.getName().toLowerCase(Locale.ROOT);
        String title = "ScopeMatrix - OAuth token enforcement matrix";
        String out = n.endsWith(".csv") ? matrix.toCsv() : n.endsWith(".md") ? matrix.toMarkdown(title) : matrix.toHtml(title);
        Files.writeString(f.toPath(), out, StandardCharsets.UTF_8);
    }

    String matrixCsv() {
        return matrix.toCsv();
    }

    /** Decoded claims of the tokens in the latest settings snapshot (thread-safe: no Swing read). */
    String describeTokens() {
        List<Token> ts = current.tokens();
        if (ts.isEmpty()) return "No tokens defined yet.";
        long now = System.currentTimeMillis() / 1000;
        StringBuilder sb = new StringBuilder();
        for (Token t : ts) sb.append(t.describe(now)).append('\n');
        if (ts.size() < 2) sb.append("Define at least one more token to compare with the owner token.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ settings

    /** Tokens are project data (they are secrets of this engagement): kept in the project file, not in global preferences. */
    private String loadTokens() {
        try {
            var d = api.persistence().extensionData();
            String v = d == null ? null : d.getString(TOKENS_KEY);
            return v == null || v.isBlank() ? TEMPLATE : v;
        } catch (RuntimeException t) {
            api.logging().logToError(TAB + ": could not read the saved tokens from the project (starting from the template): " + t, t);
            return TEMPLATE;
        }
    }

    /** Saves the token text into the project. Takes the text, never reads the Swing component (also runs on unload). */
    private void saveTokens(String text) {
        if (text == null) return;
        try {
            var d = api.persistence().extensionData();
            if (d != null) d.setString(TOKENS_KEY, text);
        } catch (RuntimeException t) {
            api.logging().logToError(TAB + ": could not save the tokens into the project (a temporary project has no "
                    + "extension data; the tokens stay in the tab until Burp closes): " + t, t);
        }
    }

    /** Validates and saves every setting. Must run on the EDT. */
    private void saveSettings() {
        refreshSettings();
        saveTokens(tokens.getText());
        Ui.savePref(api, "sm.aud", apiAudience.getText());
        Ui.savePref(api, "sm.clients", allowedClients.getText());
        Ui.savePref(api, "sm.strip", extraStrip.getText());
        Ui.savePref(api, "sm.readback", readBackPath.getText());
        Ui.savePref(api, "sm.threshold", String.valueOf(threshold.getValue()));
        Ui.savePref(api, "sm.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "sm.skew", String.valueOf(clockSkew.getValue()));
        Ui.savePref(api, "sm.max", String.valueOf(maxEndpoints.getValue()));
        Ui.savePrefBool(api, "sm.confirm", confirmWrites.isSelected());
        Ui.savePrefBool(api, "sm.del", includeDeletes.isSelected());
        Ui.savePrefBool(api, "sm.histwrites", historyWrites.isSelected());
        Ui.savePrefBool(api, "sm.scope", inScopeOnly.isSelected());
        Ui.savePrefBool(api, "sm.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "sm.scan", activeScan.isSelected());
    }

    /** Must be called on the EDT. */
    Settings snapshot() {
        String text = tokens.getText();
        return new Settings(text, List.copyOf(Token.parse(text)), list(apiAudience.getText()), list(allowedClients.getText()),
                list(extraStrip.getText()), readBackPath.getText().trim(), ((Number) threshold.getValue()).doubleValue(),
                ((Number) delayMs.getValue()).intValue(), ((Number) clockSkew.getValue()).longValue(),
                ((Number) maxEndpoints.getValue()).intValue(), confirmWrites.isSelected(), includeDeletes.isSelected(),
                historyWrites.isSelected(), inScopeOnly.isSelected(), reportIssues.isSelected(), activeScan.isSelected());
    }

    static List<String> list(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return List.copyOf(out);
        for (String p : s.split("[,\\s]+")) if (!p.isBlank()) out.add(p.trim());
        return List.copyOf(out);
    }

    private static int parseInt(String s, int def) {
        if (s == null) return def;
        try { return Integer.parseInt(s.trim()); } catch (NumberFormatException e) { return def; }   // saved preference is not a number
    }

    private static double parseDouble(String s, double def) {
        if (s == null) return def;
        try { return Double.parseDouble(s.trim()); } catch (NumberFormatException e) { return def; }   // saved preference is not a number
    }

    // ------------------------------------------------------------------ engine

    /** Can a manual run start? Reports why not in the log and the status line. */
    private boolean ready(Settings s) {
        if (s.tokens().size() < 2 || s.owner() == null) {
            String why = "define at least two tokens (the owner's full token and one to test) in the ScopeMatrix tab.";
            log(why);
            setStatus("Not run: " + why);
            return false;
        }
        for (String p : Token.problems(s.tokensText())) log("token setting: " + p);
        for (String p : settingsProblems(String.join(",", s.extraStrip()), s.readBack(), s.confirmWrites())) log("setting: " + p);
        setStatus(" ");
        return true;
    }

    static Judge.Resp resp(HttpRequestResponse rr) {
        if (!Net.ok(rr)) return new Judge.Resp(-1, "", null, null);
        var r = rr.response();
        return new Judge.Resp(r.statusCode(), r.bodyToString(), r.headerValue("WWW-Authenticate"), r.headerValue("Location"));
    }

    /**
     * One matrix row for one API request. Holds the settings snapshot and the {@link Http} to send with (Burp's
     * scanner connection for active scans, {@code api.http()} for manual runs) and collects the issues it finds.
     * Shared by the context-menu action, the Proxy-history batch and the active scan check.
     */
    private final class Run {
        final Settings s;
        final Http http;
        final boolean manual;
        final List<AuditIssue> issues = new ArrayList<>();

        Run(Settings s, Http http, boolean manual) {
            this.s = s;
            this.http = http;
            this.manual = manual;
        }

        /** Unload always stops; the tab's Stop button only stops manual runs (scanner tasks are managed by Burp). */
        boolean stopped() {
            return unloaded || (manual && stop.get());
        }

        HttpRequestResponse send(HttpRequest r) {
            HttpRequestResponse rr = Net.send(http, r);
            if (!Net.ok(rr)) {
                errors.incrementAndGet();
                api.logging().logToError(TAB + ": no response to " + r.method() + " " + r.url() + " (counted under Errors in the ScopeMatrix tab)");
            }
            if (s.delay() > 0) Workers.sleep(s.delay());
            return rr;
        }

        /** Build the matrix row for one API request. Runs on a worker or scanner thread. */
        void test(HttpRequest req) {
            String phase = "start";
            try {
                if (stopped()) return;
                String method = req.method().toUpperCase(Locale.ROOT);
                String endpoint = Judge.endpointKey(method, req.url());
                Token owner = s.owner();
                if (s.inScopeOnly() && !inScope(req.url())) {
                    skipped(req, owner, "SKIPPED", "out of Burp scope (untick 'Only in-scope requests' to override)");
                    return;
                }
                if (method.equals("DELETE") && !s.includeDeletes()) {
                    skipped(req, owner, "SKIPPED", "DELETE is not replayed unless 'Allow replaying DELETE requests' is ticked");
                    return;
                }
                Set<String> names = s.tokenHeaders();
                long now = System.currentTimeMillis() / 1000;

                phase = "baselines";
                HttpRequestResponse ownerRr = send(owner.apply(req, names));
                HttpRequestResponse noneRr = send(Token.strip(req, names));
                Judge.Resp o = resp(ownerRr), n = resp(noneRr);
                String unusable = Judge.baseline(o, n, s.threshold());
                endpointsDone.incrementAndGet();
                if (unusable != null) {
                    LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
                    m.put("Owner token: " + owner.name, ownerRr);
                    m.put("No token", noneRr);
                    addRow(req, owner.name, owner.summary(now), ownerRr, "-", "UNUSABLE", unusable, ResultsTable.YELLOW, m);
                    matrix.put(endpoint, owner.name, "UNUSABLE");
                    refreshMatrix();
                    log("endpoint not usable: " + endpoint + " - " + unusable);
                    return;
                }
                LinkedHashMap<String, HttpRequestResponse> base = new LinkedHashMap<>();
                base.put("Owner token: " + owner.name, ownerRr);
                base.put("No token", noneRr);
                addRow(req, owner.name, owner.summary(now), ownerRr, "100%", "ACCEPTED (baseline)", "owner / full token", null, base);
                matrix.put(endpoint, owner.name, "ACCEPTED (baseline)");
                Judge.Decision nd = Judge.classify(o, n, n, s.threshold());
                addRow(req, Matrix.NO_TOKEN, "-", noneRr, pct(nd.score()), nd.cell() + " (baseline)", nd.reason(), null, base);
                matrix.put(endpoint, Matrix.NO_TOKEN, nd.cell() + " (baseline)");
                refreshMatrix();

                List<String> resourceAud = s.apiAud().isEmpty() ? owner.aud : s.apiAud();
                boolean write = Judge.isWrite(method);
                // A malformed read-back path skips the write confirmation: say so in every affected cell, never silently.
                String readBackBad = write && s.confirmWrites() ? Judge.readBackProblem(s.readBack()) : null;
                if (readBackBad != null)
                    api.logging().logToError(TAB + ": write confirmation skipped for " + endpoint + ": 'Write read-back path' - " + readBackBad);
                for (Token t : s.tokens()) {
                    if (t.owner) continue;
                    if (stopped()) { log("stopped"); return; }
                    phase = "token " + t.name;
                    HttpRequestResponse before = null, after = null;
                    HttpRequest readBack = write && s.confirmWrites() && readBackBad == null ? readBack(req, s.readBack(), owner, names) : null;
                    if (readBack != null) before = send(readBack);
                    HttpRequestResponse rr = send(t.apply(req, names));
                    Judge.Decision d = Judge.classify(o, n, resp(rr), s.threshold());
                    List<Judge.Flag> flags = d.cell() == Judge.Cell.ACCEPTED
                            ? Judge.flags(t, owner, resourceAud, s.clients(), method, now, s.skew()) : List.of();
                    String confirm = "";
                    if (readBack != null && d.cell() == Judge.Cell.ACCEPTED) {
                        after = send(readBack);
                        boolean changed = Net.ok(before) && Net.ok(after) && Judge.success(Net.status(after))
                                && !Net.body(before).equals(Net.body(after));
                        confirm = changed ? " - write confirmed by read-back" : " - read-back unchanged";
                    } else if (readBackBad != null && d.cell() == Judge.Cell.ACCEPTED) {
                        confirm = " - read-back skipped: invalid 'Write read-back path' (" + readBackBad + ")";
                    }
                    String cell = d.cell().name();
                    if (!flags.isEmpty()) {
                        List<String> fs = new ArrayList<>();
                        for (Judge.Flag f : flags) fs.add(f.shortName());
                        cell += " [" + String.join(", ", fs) + "]";
                    }
                    String reason;
                    if (flags.isEmpty()) reason = d.reason() + confirm;
                    else {
                        List<String> ls = new ArrayList<>();
                        for (Judge.Flag f : flags) ls.add(f.label);
                        reason = String.join("; ", ls) + " - " + d.reason() + confirm;
                    }
                    LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>(base);
                    m.put("Token: " + t.name, rr);
                    if (before != null) m.put("Owner read-back before", before);
                    if (after != null) m.put("Owner read-back after", after);
                    Color color = !flags.isEmpty() ? ResultsTable.RED : d.cell() == Judge.Cell.UNKNOWN ? ResultsTable.YELLOW : null;
                    addRow(req, t.name, t.summary(now), rr, pct(d.score()), cell, reason, color, m);
                    matrix.put(endpoint, t.name, cell);
                    refreshMatrix();
                    if (!flags.isEmpty()) {
                        findings.incrementAndGet();
                        for (Judge.Flag f : flags)
                            issues.add(issue(req, t, owner, f, d, confirm.contains("confirmed"), ownerRr, noneRr, rr, after, now));
                    }
                }
            } catch (RuntimeException t) {
                errors.incrementAndGet();
                api.logging().logToError(TAB + ": error testing " + req.method() + " " + req.url() + " (phase: " + phase + "): " + t, t);
                setStatus("Last error: " + req.method() + " " + req.url() + " (" + phase + ") - see the extension's error output");
            } finally {
                updateStats();
            }
        }
    }

    /** Manual run (context menu or Proxy-history batch): flagged cells go to the site map as issues. */
    void testManual(Settings s, HttpRequest req) {
        Run run = new Run(s, api.http(), true);
        run.test(req);
        if (!s.reportIssues()) return;
        for (AuditIssue i : run.issues) {
            try {
                // A manual run is not a scanner task, so its findings are added to the site map.
                api.siteMap().add(i);
            } catch (RuntimeException e) {
                errors.incrementAndGet();
                updateStats();
                api.logging().logToError(TAB + ": could not add the issue \"" + i.name() + "\" for " + req.url()
                        + " to the site map (Burp issues need Burp Suite Professional; the result is still in the ScopeMatrix table): " + e);
            }
        }
    }

    /**
     * Active scan check (Burp Suite Professional). Once at least two tokens are configured and "Run during active scans"
     * is ticked, Burp's scanner builds the matrix row for every audited request that carries one of the token headers:
     * GET only unless POST/PUT/PATCH are explicitly allowed, never DELETE. Burp handles scheduling, de-duplication and
     * the issue lifecycle. The request count per base request is bounded: 2 baselines + one per token (+ read-backs).
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "ScopeMatrix OAuth token enforcement"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            if (unloaded || base == null || base.request() == null || !s.activeScan() || !s.configured()) return AuditResult.auditResult();
            HttpRequest req = base.request();
            boolean carries = false;
            for (String h : s.tokenHeaders()) if (req.hasHeader(h)) { carries = true; break; }
            if (!Judge.scanCandidate(req.method(), req.pathWithoutQuery(), carries, s.historyWrites())) return AuditResult.auditResult();
            if (s.inScopeOnly() && !inScope(req.url())) return AuditResult.auditResult();
            Run run = new Run(s, http, false);
            run.test(req);
            return AuditResult.auditResult(s.reportIssues() ? run.issues : List.of());
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    private boolean inScope(String url) {
        try {
            return api.scope().isInScope(url);
        } catch (RuntimeException t) {
            errors.incrementAndGet();
            api.logging().logToError(TAB + ": could not check Burp scope for " + url + " (treated as out of scope): " + t, t);
            return false;
        }
    }

    /** The owner's GET used to confirm that an accepted write changed something. */
    static HttpRequest readBack(HttpRequest write, String override, Token owner, Set<String> names) {
        String path = override == null || override.isBlank() ? write.path() : override.trim();
        String l = path.toLowerCase(Locale.ROOT);
        if (l.startsWith("http://") || l.startsWith("https://")) {
            int slash = path.indexOf('/', path.indexOf("://") + 3);
            path = slash < 0 ? "/" : path.substring(slash);
        }
        HttpRequest r = write.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        return owner.apply(r, names);
    }

    private void skipped(HttpRequest req, Token owner, String cell, String reason) {
        addRow(req, owner == null ? "-" : owner.name, "-", null, "-", cell, reason, null, new LinkedHashMap<>());
        log(cell.toLowerCase(Locale.ROOT) + " " + req.method() + " " + req.url() + " - " + reason);
    }

    private static String pct(double score) {
        return Math.round(score * 100) + "%";
    }

    private void addRow(HttpRequest req, String token, String claims, HttpRequestResponse rr, String match, String cell,
                        String reason, Color color, LinkedHashMap<String, HttpRequestResponse> msgs) {
        ResultsTable t = table;
        if (t == null) return;   // the tab is still being built
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        for (var e : msgs.entrySet()) if (e.getValue() != null) m.put(e.getKey(), e.getValue());
        t.add(new Object[]{counter.incrementAndGet(), req.method(), req.url(), token, claims,
                rr == null ? "-" : String.valueOf(Net.status(rr)), match, cell, reason}, color, m);
    }

    private String statsText() {
        return "Endpoints: " + endpointsDone.get() + " | Cells: " + counter.get() + " | Flagged: " + findings.get()
                + " | Errors: " + errors.get();
    }

    private void updateStats() {
        Ui.later(() -> {
            JLabel l = stats;
            if (l == null) return;
            l.setText(statsText());
            l.setForeground(errors.get() > 0 ? ERROR_RED : null);
        });
    }

    private void setStatus(String text) {
        Ui.later(() -> { JLabel l = status; if (l != null) l.setText(text); });
    }

    private AuditIssue issue(HttpRequest req, Token t, Token owner, Judge.Flag f, Judge.Decision d, boolean confirmed,
                             HttpRequestResponse ownerRr, HttpRequestResponse noneRr, HttpRequestResponse rr,
                             HttpRequestResponse after, long now) {
        String why = switch (f) {
            case EXPIRED -> "The token's <b>exp</b> claim is in the past (" + Text.html(String.valueOf(java.time.Instant.ofEpochSecond(t.exp == null ? 0 : t.exp)))
                    + "), yet the API served the request.";
            case OTHER_AUDIENCE -> "The token's audience <b>" + Text.html(String.join(", ", t.aud)) + "</b> does not include this API's audience"
                    + ", yet the API served the request. A token issued for another resource server can be replayed here.";
            case OTHER_CLIENT -> "The token was issued to client <b>" + Text.html(t.client) + "</b>, which is not in the allowed client list, "
                    + "yet the API served the request.";
            case OTHER_ISSUER -> "The token comes from another issuer / tenant (<b>" + Text.html(t.iss == null ? "" : t.iss)
                    + (t.tenant == null ? "" : " / " + Text.html(t.tenant)) + "</b>) than the owner token, yet the API served the request.";
            case READONLY_WRITE -> "The token's scope is read-only (<b>" + Text.html(String.join(" ", t.scopes)) + "</b>), yet the API "
                    + "accepted the state-changing <b>" + Text.html(req.method()) + "</b> request"
                    + (confirmed ? " and an owner read-back confirmed the change." : ".");
            case EXPECTED_REJECT -> "The tester marked this token <b>@expect reject</b>, yet the API served the request.";
        };
        String detail = "ScopeMatrix replayed <b>" + Text.html(req.method() + " " + req.url()) + "</b> with several OAuth access tokens. "
                + "Baselines: the owner token <b>" + Text.html(owner.name) + "</b> got status " + Net.status(ownerRr)
                + ", the request without a token got status " + Net.status(noneRr) + ".<br><br>"
                + "The token <b>" + Text.html(t.name) + "</b> (" + Text.html(t.summary(now)) + ") got status " + Net.status(rr)
                + " and a response " + pct(d.score()) + " similar to the owner's: <b>ACCEPTED</b> (" + Text.html(d.reason()) + ").<br><br>"
                + why + "<br><br>Evidence: owner-token request, no-token request, and the request with this token"
                + (after != null ? ", plus the owner read-back after the write" : "") + ".";
        return Issues.issue(
                f.issueName + " (" + TAB + ")",
                detail,
                "Validate every access token on the resource server for every request: signature, issuer, <b>exp</b>/<b>nbf</b>, "
                        + "that <b>aud</b> names this API, that the client is allowed, and that the token's <b>scope</b> grants "
                        + "the specific operation (e.g. a write scope for POST/PUT/PATCH/DELETE). Deny by default.",
                "OAuth 2.0 access tokens carry their limits as claims. If the API only checks that a token is present or "
                        + "well-formed, a narrowly scoped, expired, or foreign token works like a full one: a read-only "
                        + "integration can modify data, a token stolen from another service can be replayed here, and "
                        + "revocation by expiry has no effect.",
                rr == null ? ownerRr : rr,
                f.high ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM,
                confirmed ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM,
                ownerRr, noneRr, rr, after);
    }

    // ------------------------------------------------------------------ Proxy history batch

    /** Build the matrix for in-scope, token-carrying API requests from Proxy history (explicit button only). */
    void runHistory(Settings s) {
        if (!ready(s)) return;
        stop.set(false);
        Workers.run(api, pool, () -> {
            try {
                Token owner = s.owner();
                Set<String> ownerHeaders = new LinkedHashSet<>();
                for (String[] h : owner.headers) ownerHeaders.add(h[0]);
                if (ownerHeaders.isEmpty()) ownerHeaders.addAll(s.extraStrip());
                Set<String> keys = new LinkedHashSet<>();
                List<ProxyHttpRequestResponse> picked = api.proxy().history(p -> {
                    if (keys.size() >= s.max()) return false;
                    HttpRequest r = p.finalRequest();
                    if (r == null || !p.hasResponse() || p.response() == null) return false;
                    boolean carries = false;
                    for (String h : ownerHeaders) if (r.hasHeader(h)) { carries = true; break; }
                    if (!Judge.historyCandidate(r.method(), r.pathWithoutQuery(), p.response().statusCode(), carries, s.historyWrites())) return false;
                    if (s.inScopeOnly() && !inScope(r.url())) return false;
                    return keys.add(Judge.endpointKey(r.method(), r.url()));
                });
                List<HttpRequest> reqs = new ArrayList<>();
                for (ProxyHttpRequestResponse p : picked) reqs.add(p.finalRequest());
                picked = null;  // do not hold history entries longer than needed
                log("Proxy history: " + reqs.size() + " endpoint(s) selected (cap " + s.max() + ")");
                if (reqs.isEmpty()) setStatus("Proxy history: no in-scope request carries the owner token's header");
                for (HttpRequest r : reqs) {
                    if (stop.get() || unloaded) break;
                    testManual(s, r);
                }
            } catch (RuntimeException t) {
                errors.incrementAndGet();
                updateStats();
                api.logging().logToError(TAB + ": Proxy-history run failed: " + t, t);
            }
        });
    }

    // ------------------------------------------------------------------ helpers

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            sel.removeIf(rr -> rr == null || rr.request() == null);
            if (sel.isEmpty()) return List.of();
            JMenuItem run = new JMenuItem("ScopeMatrix: build token matrix (" + sel.size() + ")");
            run.addActionListener(e -> {
                // Runs on the EDT: every setting is captured here; worker threads never touch Swing components.
                saveSettings();
                Settings s = current;
                if (!ready(s)) return;
                stop.set(false);
                tokenInfo.setText(describeTokens());
                for (HttpRequestResponse rr : sel) {
                    HttpRequest r = rr.request();
                    Workers.run(api, pool, () -> testManual(s, r));
                }
            });
            JMenuItem imp = new JMenuItem("ScopeMatrix: import token from this request");
            HttpRequest first = sel.get(0).request();
            String header = null;
            // the menu may be built off the EDT: use the settings snapshot, not the text field
            List<String> candidates = new ArrayList<>(List.of("Authorization"));
            candidates.addAll(current.extraStrip());
            for (String h : candidates) if (first.hasHeader(h)) { header = h; break; }
            imp.setEnabled(sel.size() == 1 && header != null);
            String hdr = header;
            imp.addActionListener(e -> {
                int n = Token.parse(tokens.getText()).size() + 1;
                String add = "\n[token" + n + "]\n" + hdr + ": " + first.headerValue(hdr) + "\n";
                tokens.append(add);   // the document listener refreshes the settings snapshot
                saveTokens(tokens.getText());
                tokenInfo.setText(describeTokens());
                log("imported the " + hdr + " header as [token" + n + "] - rename it and mark the owner token with @owner.");
            });
            return List.of(run, imp);
        }
    }
}
