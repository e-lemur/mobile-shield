package com.elemur.shield;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Audit des applications installées : liste uniquement les permissions sensibles déjà
 * demandées par l'application. N'effectue aucun appel réseau. Fonctionne entièrement
 * avec les APIs publiques du PackageManager.
 */
public final class AppAuditor {

    // Permissions jugées particulièrement sensibles pour un usage grand public.
    public static final Set<String> SENSITIVE = new HashSet<>(Arrays.asList(
            android.Manifest.permission.READ_SMS,
            android.Manifest.permission.RECEIVE_SMS,
            android.Manifest.permission.SEND_SMS,
            android.Manifest.permission.READ_CONTACTS,
            android.Manifest.permission.RECORD_AUDIO,
            android.Manifest.permission.CAMERA,
            android.Manifest.permission.ACCESS_FINE_LOCATION,
            android.Manifest.permission.ACCESS_BACKGROUND_LOCATION,
            android.Manifest.permission.READ_CALL_LOG,
            android.Manifest.permission.WRITE_CALL_LOG,
            android.Manifest.permission.READ_PHONE_STATE,
            android.Manifest.permission.SYSTEM_ALERT_WINDOW,
            android.Manifest.permission.REQUEST_INSTALL_PACKAGES,
            android.Manifest.permission.BIND_ACCESSIBILITY_SERVICE,
            android.Manifest.permission.BIND_DEVICE_ADMIN,
            android.Manifest.permission.READ_EXTERNAL_STORAGE,
            android.Manifest.permission.WRITE_EXTERNAL_STORAGE
    ));

    public static final class AppReport {
        public final String label;
        public final String packageName;
        public final boolean systemApp;
        public final boolean sideloaded;
        public final List<String> sensitivePermissions;

        public AppReport(String label, String packageName, boolean systemApp,
                         boolean sideloaded, List<String> sensitivePermissions) {
            this.label = label;
            this.packageName = packageName;
            this.systemApp = systemApp;
            this.sideloaded = sideloaded;
            this.sensitivePermissions = sensitivePermissions;
        }

        public int riskScore() {
            int score = sensitivePermissions.size();
            if (sideloaded) score += 3;
            return score;
        }
    }

    private AppAuditor() {}

    public static List<AppReport> audit(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        List<PackageInfo> installed = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        List<AppReport> out = new ArrayList<>();
        for (PackageInfo pi : installed) {
            if (pi.applicationInfo == null) continue;
            ApplicationInfo ai = pi.applicationInfo;

            boolean isSystem = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            String installer = null;
            try {
                installer = pm.getInstallerPackageName(pi.packageName);
            } catch (IllegalArgumentException ignored) { }
            boolean sideloaded = !isSystem && (installer == null
                    || installer.equals("com.android.shell")
                    || installer.equals("com.android.packageinstaller")
                    || installer.equals("unknown"));

            List<String> sensitives = new ArrayList<>();
            if (pi.requestedPermissions != null) {
                for (String p : pi.requestedPermissions) {
                    if (SENSITIVE.contains(p)) {
                        sensitives.add(p);
                    }
                }
            }

            // On garde les apps système SEULEMENT si elles ont des permissions sensibles,
            // pour ne pas noyer l'utilisateur dans les composants internes d'Android.
            if (isSystem && sensitives.isEmpty()) continue;

            String label = ai.loadLabel(pm).toString();
            out.add(new AppReport(label, pi.packageName, isSystem, sideloaded, sensitives));
        }
        Collections.sort(out, new Comparator<AppReport>() {
            @Override public int compare(AppReport a, AppReport b) {
                return Integer.compare(b.riskScore(), a.riskScore());
            }
        });
        return out;
    }

    public static String prettyPermission(String p) {
        int dot = p.lastIndexOf('.');
        return dot >= 0 ? p.substring(dot + 1) : p;
    }
}
