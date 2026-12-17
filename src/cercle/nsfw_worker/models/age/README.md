# Estimateur d’âge (visages)

- `face_deploy.prototxt` + `face_res10.caffemodel` — SSD OpenCV (300×300).
- `age_deploy.prototxt` + `age_net.caffemodel` — Levi/Hassner, 8 classes
  (0–2, 4–6, 8–12, 15–20, 25–32, 38–43, 48–53, 60–100).

Les `.caffemodel` se téléchargent au premier scan s’ils manquent.

Ce n’est **pas** une preuve légale. Faux positifs acceptés.
Les classes jusqu’à 15–20 sont traitées comme mineur (seuil 21).
