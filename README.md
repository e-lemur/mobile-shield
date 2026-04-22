# Bouclier Mobile (MVP Android)

Petit bouclier **défensif** qui complète votre antivirus :

- **Lien / SMS** : collez (ou partagez depuis une autre app) un lien ou un SMS suspect. L'app analyse localement le texte et pointe les signes d'arnaque (URL en IP brute, raccourcisseur, TLD douteux, imitation de marque type La Poste / Ameli / impots, caractères non-ASCII, APK direct, etc.). **Aucun appel réseau** — toute l'analyse est locale.
- **Applications** : audite les applications installées et liste celles qui demandent des permissions sensibles (SMS, contacts, micro, caméra, localisation précise, installation d'APK, services d'accessibilité, etc.). Indique aussi celles **installées hors du Play Store**.
- **Tableau de bord** : vue synthétique (OK / à surveiller / alertes).

> Cet outil est un **bouclier complémentaire**. Il ne remplace pas votre antivirus ni les bonnes pratiques (ne pas cliquer, ne pas donner ses codes, etc.).

## Construire

```bash
export ANDROID_HOME=/home/ubuntu/android-sdk
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
/home/ubuntu/gradle-8.10.2/bin/gradle :app:assembleDebug
```

APK : `app/build/outputs/apk/debug/app-debug.apk`.

## Installer sur votre téléphone

1. Activez **Sources inconnues** dans les paramètres Android pour l'application d'installation (Chrome, Files, etc.).
2. Copiez le fichier `.apk` sur le téléphone.
3. Ouvrez-le et confirmez l'installation.
