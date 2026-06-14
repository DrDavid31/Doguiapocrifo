# Como subir DOGUI Awareness a DrDavid31/Doguiapocrifo

Repositorio:

```text
https://github.com/drdavid31/Doguiapocrifo
```

Sitio esperado en GitHub Pages:

```text
https://drdavid31.github.io/Doguiapocrifo/
```

GitHub Pages publicara la interfaz estatica. Las funciones avanzadas de DNS, HTTP, screenshots, SQLite, Intel Owl, Tranco, SPF/DMARC/MX, evidencia forense, reportes CTI y takedown viven en `backend/` y se despliegan en un servidor online usando `Dockerfile.full` o FastAPI.

## Importante

GitHub Pages necesita encontrar `index.html` en la raiz del repositorio. No subas este proyecto como un solo archivo `.zip` dentro del repo. Debes descomprimirlo y subir el contenido de la carpeta.

La estructura correcta en GitHub debe verse asi:

```text
Doguiapocrifo/
  index.html
  styles.css
  app.js
  assets/
  README.md
  .github/
  ...
```

No asi:

```text
Doguiapocrifo/
  dogui-awareness-github-ready.zip
```

## Opcion 1: Subir desde la web de GitHub

1. Descomprime `dogui-awareness-github-ready.zip`.
2. Entra a `https://github.com/drdavid31/Doguiapocrifo`.
3. Elimina el ZIP anterior si solo tienes `dogui sitip apocrifo.zip` en el repo.
4. Usa `Add file > Upload files`.
5. Arrastra todos los archivos y carpetas que estan dentro de la carpeta `dogui-awareness`.
6. Confirma con `Commit changes`.

Para activar GitHub Pages:

1. Ve a `Settings > Pages`.
2. En `Build and deployment`, selecciona `GitHub Actions`.
3. Espera a que termine el workflow `Deploy static site to GitHub Pages`.
4. Abre `https://drdavid31.github.io/Doguiapocrifo/`.

## Opcion 2: Subir con git

Desde la carpeta descomprimida `dogui-awareness`:

```bash
git init
git branch -M main
git add .
git commit -m "Publicar DOGUI Awareness"
git remote add origin https://github.com/drdavid31/Doguiapocrifo.git
git push -u origin main
```

Si el repositorio ya tiene commits y quieres reemplazar su contenido con esta version:

```bash
git remote add origin https://github.com/drdavid31/Doguiapocrifo.git
git fetch origin main
git branch -M main
git add .
git commit -m "Publicar plataforma DOGUI Awareness"
git push -u origin main
```

Si GitHub rechaza el push porque el repo remoto ya tiene historial diferente, usa la opcion web o clona primero el repo y copia estos archivos dentro.

## Opcion 3: Clonar el repo y copiar archivos

```bash
git clone https://github.com/drdavid31/Doguiapocrifo.git
cd Doguiapocrifo
```

Despues copia dentro de esa carpeta todos los archivos de este proyecto, excepto la carpeta `.git` si existiera. Luego:

```bash
git add .
git commit -m "Publicar plataforma DOGUI Awareness"
git push
```

## Verificacion rapida

Despues del push, revisa:

- `Actions`: el workflow debe terminar en verde.
- `Settings > Pages`: debe mostrar la URL publicada.
- `https://drdavid31.github.io/Doguiapocrifo/`: debe abrir la plataforma, no un 404.

## Archivos importantes incluidos

- `.github/workflows/pages.yml`: publica automaticamente en GitHub Pages.
- `.nojekyll`: evita problemas con archivos estaticos en Pages.
- `index.html`: archivo principal que GitHub Pages necesita en la raiz.
- `backend/`: API FastAPI para analisis CTI tecnico.
- `Dockerfile.full`: despliegue completo de plataforma + backend.
- `README.md`: explica el proyecto.
- `SECURITY.md`: recomendaciones basicas de seguridad.
- `netlify.toml`, `vercel.json`, `Dockerfile`, `nginx.conf`: alternativas de despliegue.
