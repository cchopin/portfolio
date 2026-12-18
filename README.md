# tely.info

Site personnel de Clémence Chopin, servi par GitHub Pages sur https://tely.info.

Site statique sans dépendance ni étape de build : deux pages HTML et une feuille de style.

```
index.html      Présentation, domaines, sélection de projets, formation, contact
projets.html    Liste des projets par domaine
css/site.css    Styles (thème clair et sombre selon le système)
articles/       Anciens articles en Markdown, non publiés sur le site
```

Aperçu local :

```bash
python3 -m http.server 8000
```

Tout push sur `main` déclenche le déploiement (`.github/workflows/deploy.yml`).
