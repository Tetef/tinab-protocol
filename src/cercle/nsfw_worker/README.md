# Filtre relais (nsfwjs MobileNetV2, MIT)

```
cd src/cercle/nsfw_worker
npm install --omit=dev --legacy-peer-deps
```

Les poids `models/mobilenet_v2/` sont versionnés. `node_modules/` ne l’est pas.
Le relais lance `classify.js` tout seul si Node est là ; sinon repli « peau ».
Mineurs : OpenCV SSD visages + `age_net.caffemodel` (téléchargés au premier scan).
`CERCLE_MINORS=0` pour couper. Seuil 21 (classe 15–20 incluse).
