package com.elemur.shield;

import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;
import com.google.android.material.textfield.TextInputEditText;

import java.util.ArrayList;
import java.util.List;

public class MainActivity extends AppCompatActivity {

    private FrameLayout container;
    private View dashboardView;
    private View linkView;
    private View appsView;

    private final List<AppAuditor.AppReport> cachedApps = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        container = findViewById(R.id.container);
        TabLayout tabs = findViewById(R.id.tabs);

        LayoutInflater inflater = LayoutInflater.from(this);
        dashboardView = inflater.inflate(R.layout.view_dashboard, container, false);
        linkView = inflater.inflate(R.layout.view_link, container, false);
        appsView = inflater.inflate(R.layout.view_apps, container, false);

        show(dashboardView);
        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(TabLayout.Tab tab) {
                switch (tab.getPosition()) {
                    case 0: show(dashboardView); refreshDashboard(); break;
                    case 1: show(linkView); break;
                    case 2: show(appsView); break;
                }
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) { }
            @Override public void onTabReselected(TabLayout.Tab tab) { }
        });

        setupLinkTab();
        setupAppsTab();
        refreshDashboard();

        // Entrée via « Partager » depuis un autre écran (SMS, navigateur…)
        Intent intent = getIntent();
        if (intent != null && Intent.ACTION_SEND.equals(intent.getAction())) {
            String shared = intent.getStringExtra(Intent.EXTRA_TEXT);
            if (shared != null && !shared.isEmpty()) {
                ((TextInputEditText) linkView.findViewById(R.id.link_input)).setText(shared);
                show(linkView);
                tabs.selectTab(tabs.getTabAt(1));
                scanLink(shared);
            }
        }
    }

    private void show(View v) {
        container.removeAllViews();
        if (v.getParent() != null) {
            ((ViewGroup) v.getParent()).removeView(v);
        }
        container.addView(v);
    }

    // ---------- Dashboard ----------

    private void refreshDashboard() {
        TextView score = dashboardView.findViewById(R.id.dash_score);
        TextView summary = dashboardView.findViewById(R.id.dash_summary);

        int risky = 0;
        int sideloaded = 0;
        for (AppAuditor.AppReport a : cachedApps) {
            if (a.sideloaded) sideloaded++;
            if (a.sensitivePermissions.size() >= 3) risky++;
        }

        String state;
        int color;
        if (cachedApps.isEmpty()) {
            state = "Pas encore analysé";
            color = Color.DKGRAY;
        } else if (risky == 0 && sideloaded == 0) {
            state = "Bouclier : OK";
            color = Color.parseColor("#0F766E");
        } else if (risky <= 2 && sideloaded == 0) {
            state = "Bouclier : à surveiller";
            color = Color.parseColor("#B45309");
        } else {
            state = "Bouclier : alertes";
            color = Color.parseColor("#B91C1C");
        }
        score.setText(state);
        score.setTextColor(color);

        if (cachedApps.isEmpty()) {
            summary.setText(
                    "Ouvrez l'onglet « Applications » et lancez une analyse.\n\n"
                  + "Ouvrez l'onglet « Lien / SMS » pour vérifier un message suspect avant de cliquer.");
        } else {
            summary.setText(
                    cachedApps.size() + " applications inspectées\n"
                  + risky + " avec au moins 3 permissions sensibles\n"
                  + sideloaded + " installées hors du Play Store");
        }
    }

    // ---------- Link tab ----------

    private void setupLinkTab() {
        MaterialButton btn = linkView.findViewById(R.id.link_scan);
        TextInputEditText input = linkView.findViewById(R.id.link_input);
        btn.setOnClickListener(v -> scanLink(input.getText() == null ? "" : input.getText().toString()));
    }

    private void scanLink(String text) {
        TextView result = linkView.findViewById(R.id.link_result);
        LinkScanner.Report report = LinkScanner.scan(text);
        if (report.findings.isEmpty()) {
            result.setText("Aucun lien détecté dans ce texte.");
            return;
        }
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        for (LinkScanner.Finding f : report.findings) {
            int start = ssb.length();
            ssb.append(prefix(f.severity)).append(" ").append(f.url).append("\n");
            ssb.setSpan(new ForegroundColorSpan(color(f.severity)),
                    start, ssb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            ssb.append("   ").append(f.reason).append("\n\n");
        }
        result.setText(ssb);
    }

    private String prefix(LinkScanner.Severity s) {
        switch (s) {
            case DANGER: return "[DANGER]";
            case WARNING: return "[À vérifier]";
            default: return "[OK]";
        }
    }

    private int color(LinkScanner.Severity s) {
        switch (s) {
            case DANGER: return Color.parseColor("#B91C1C");
            case WARNING: return Color.parseColor("#B45309");
            default: return Color.parseColor("#0F766E");
        }
    }

    // ---------- Apps tab ----------

    private AppsAdapter adapter;

    private void setupAppsTab() {
        RecyclerView rv = appsView.findViewById(R.id.apps_list);
        rv.setLayoutManager(new LinearLayoutManager(this));
        adapter = new AppsAdapter(cachedApps);
        rv.setAdapter(adapter);

        MaterialButton btn = appsView.findViewById(R.id.apps_scan);
        btn.setOnClickListener(v -> {
            cachedApps.clear();
            cachedApps.addAll(AppAuditor.audit(this));
            adapter.notifyDataSetChanged();
            refreshDashboard();
        });
    }
}
