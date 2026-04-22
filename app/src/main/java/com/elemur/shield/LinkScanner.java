package com.elemur.shield;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Heuristique défensive : repère les URLs à risque dans un texte (SMS, email, etc.).
 * N'appelle jamais Internet — toute l'analyse est locale.
 */
public final class LinkScanner {

    public enum Severity { OK, WARNING, DANGER }

    public static final class Finding {
        public final Severity severity;
        public final String url;
        public final String reason;
        public Finding(Severity s, String u, String r) { severity = s; url = u; reason = r; }
    }

    public static final class Report {
        public final List<Finding> findings = new ArrayList<>();
        public Severity worst() {
            Severity w = Severity.OK;
            for (Finding f : findings) {
                if (f.severity.ordinal() > w.ordinal()) w = f.severity;
            }
            return w;
        }
    }

    private static final Pattern URL_PATTERN = Pattern.compile(
            "(?i)\\b((?:https?://|www\\.)[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+)");

    private static final List<String> SHORTENERS = Arrays.asList(
            "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "rb.gy",
            "is.gd", "cutt.ly", "s.id", "shorturl.at", "rebrand.ly",
            "lnkd.in", "buff.ly", "t.ly");

    // TLDs qu'on voit très souvent dans le phishing / arnaques mobiles.
    private static final List<String> SUSPICIOUS_TLDS = Arrays.asList(
            "zip", "mov", "xyz", "top", "click", "work", "country",
            "gq", "cf", "tk", "ml", "rest", "monster", "buzz", "review");

    // Marques fréquemment usurpées en France et leurs domaines légitimes.
    // Toute occurrence d'une marque dans un domaine qui n'est pas un sous-domaine
    // du domaine officiel est très suspecte.
    private static final String[][] BRANDS = {
            {"laposte", "laposte.fr"},
            {"chronopost", "chronopost.fr"},
            {"colissimo", "colissimo.fr"},
            {"ameli", "ameli.fr"},
            {"impots", "impots.gouv.fr"},
            {"caf", "caf.fr"},
            {"orange", "orange.fr"},
            {"free", "free.fr"},
            {"sfr", "sfr.fr"},
            {"bouygtel", "bouyguestelecom.fr"},
            {"paypal", "paypal.com"},
            {"google", "google.com"},
            {"apple", "apple.com"},
            {"microsoft", "microsoft.com"},
            {"netflix", "netflix.com"},
            {"amazon", "amazon.fr"},
    };

    private LinkScanner() {}

    public static Report scan(String text) {
        Report report = new Report();
        if (text == null) return report;
        Matcher m = URL_PATTERN.matcher(text);
        while (m.find()) {
            String raw = m.group(1);
            analyzeOne(raw, report);
        }
        return report;
    }

    private static void analyzeOne(String raw, Report report) {
        String url = raw;
        if (!url.toLowerCase(Locale.ROOT).startsWith("http")) {
            url = "http://" + url;
        }
        String host = extractHost(url);
        if (host == null || host.isEmpty()) {
            report.findings.add(new Finding(Severity.WARNING, raw,
                    "URL malformée, impossible d'identifier le domaine."));
            return;
        }
        String hostLower = host.toLowerCase(Locale.ROOT);

        // 1) Scheme http:// → risque transport en clair
        if (raw.toLowerCase(Locale.ROOT).startsWith("http://")) {
            report.findings.add(new Finding(Severity.WARNING, raw,
                    "Lien en http:// (non chiffré). Préférer https:// ou se méfier."));
        }

        // 2) Adresse IP pure à la place d'un nom de domaine
        if (hostLower.matches("^(\\d{1,3}\\.){3}\\d{1,3}$")) {
            report.findings.add(new Finding(Severity.DANGER, raw,
                    "Le lien pointe vers une adresse IP brute, typique d'arnaques."));
            return;
        }

        // 3) Raccourcisseur d'URL : destination invisible
        for (String s : SHORTENERS) {
            if (hostLower.equals(s) || hostLower.endsWith("." + s)) {
                report.findings.add(new Finding(Severity.WARNING, raw,
                        "Lien raccourci (" + s + ") : destination cachée, à ouvrir avec prudence."));
                break;
            }
        }

        // 4) Caractères non-ASCII (IDN) = potentielle attaque homographe
        for (int i = 0; i < hostLower.length(); i++) {
            if (hostLower.charAt(i) > 0x7F) {
                report.findings.add(new Finding(Severity.DANGER, raw,
                        "Le domaine contient des caractères non-ASCII (possible imitation visuelle)."));
                break;
            }
        }

        // 5) TLD à risque
        int lastDot = hostLower.lastIndexOf('.');
        if (lastDot >= 0) {
            String tld = hostLower.substring(lastDot + 1);
            if (SUSPICIOUS_TLDS.contains(tld)) {
                report.findings.add(new Finding(Severity.WARNING, raw,
                        "Extension ." + tld + " très utilisée par les sites frauduleux."));
            }
        }

        // 6) Usurpation de marque
        for (String[] brand : BRANDS) {
            String name = brand[0];
            String official = brand[1];
            if (hostLower.contains(name) && !hostLower.equals(official)
                    && !hostLower.endsWith("." + official)) {
                report.findings.add(new Finding(Severity.DANGER, raw,
                        "Imite la marque « " + name + " » mais le domaine n'est pas " + official + "."));
                break;
            }
        }

        // 7) Hostname avec beaucoup de tirets / longueur anormale
        int dashes = 0;
        for (int i = 0; i < hostLower.length(); i++) {
            if (hostLower.charAt(i) == '-') dashes++;
        }
        if (dashes >= 3 || hostLower.length() > 40) {
            report.findings.add(new Finding(Severity.WARNING, raw,
                    "Nom de domaine très long ou avec beaucoup de tirets (souvent du phishing)."));
        }

        // 8) Credentials en URL : http://user:pass@domaine
        if (raw.contains("@") && raw.indexOf("@") < raw.indexOf(host) + host.length()) {
            report.findings.add(new Finding(Severity.DANGER, raw,
                    "L'URL contient un identifiant intégré : technique classique d'arnaque."));
        }

        // 9) Lien APK direct
        if (raw.toLowerCase(Locale.ROOT).endsWith(".apk")) {
            report.findings.add(new Finding(Severity.DANGER, raw,
                    "Téléchargement direct d'un APK hors du Play Store : dangereux."));
        }

        boolean hasFinding = false;
        for (Finding f : report.findings) {
            if (f.url.equals(raw)) { hasFinding = true; break; }
        }
        if (!hasFinding) {
            report.findings.add(new Finding(Severity.OK, raw,
                    "Aucun indicateur suspect détecté par l'analyse locale."));
        }
    }

    private static String extractHost(String url) {
        try {
            String stripped = url;
            int scheme = stripped.indexOf("://");
            if (scheme >= 0) stripped = stripped.substring(scheme + 3);
            int at = stripped.indexOf('@');
            if (at >= 0) stripped = stripped.substring(at + 1);
            int slash = stripped.indexOf('/');
            if (slash >= 0) stripped = stripped.substring(0, slash);
            int colon = stripped.indexOf(':');
            if (colon >= 0) stripped = stripped.substring(0, colon);
            int q = stripped.indexOf('?');
            if (q >= 0) stripped = stripped.substring(0, q);
            return stripped;
        } catch (Exception e) {
            return null;
        }
    }
}
