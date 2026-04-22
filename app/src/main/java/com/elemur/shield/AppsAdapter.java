package com.elemur.shield;

import android.graphics.Color;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import java.util.List;

public class AppsAdapter extends RecyclerView.Adapter<AppsAdapter.Holder> {

    private final List<AppAuditor.AppReport> items;

    public AppsAdapter(List<AppAuditor.AppReport> items) {
        this.items = items;
    }

    @NonNull
    @Override
    public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.row_app, parent, false);
        return new Holder(v);
    }

    @Override
    public void onBindViewHolder(@NonNull Holder h, int position) {
        AppAuditor.AppReport a = items.get(position);
        h.name.setText(a.label + (a.sideloaded ? "  ⚠" : ""));
        h.pkg.setText(a.packageName + (a.systemApp ? "  · système" : ""));

        StringBuilder sb = new StringBuilder();
        if (a.sideloaded) sb.append("Hors Play Store · ");
        if (a.sensitivePermissions.isEmpty()) {
            sb.append("Aucune permission sensible.");
        } else {
            sb.append(a.sensitivePermissions.size()).append(" permissions sensibles : ");
            for (int i = 0; i < a.sensitivePermissions.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(AppAuditor.prettyPermission(a.sensitivePermissions.get(i)));
            }
        }
        h.risk.setText(sb.toString());
        int color;
        int score = a.riskScore();
        if (score >= 5) color = Color.parseColor("#B91C1C");
        else if (score >= 2) color = Color.parseColor("#B45309");
        else color = Color.parseColor("#0F766E");
        h.risk.setTextColor(color);
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static class Holder extends RecyclerView.ViewHolder {
        final TextView name;
        final TextView pkg;
        final TextView risk;
        Holder(@NonNull View itemView) {
            super(itemView);
            name = itemView.findViewById(R.id.app_name);
            pkg = itemView.findViewById(R.id.app_package);
            risk = itemView.findViewById(R.id.app_risk);
        }
    }
}
