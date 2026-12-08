"""
Modèle de détection d'anomalies : Isolation Forest (scikit-learn).

Principe : l'Isolation Forest construit des arbres aléatoires qui « isolent »
chaque observation. Une connexion anormale (rare et différente des autres) est
isolée en peu de coupures : son score d'anomalie est donc élevé.
Apprentissage non supervisé : aucun log n'a besoin d'être étiqueté.
"""
import numpy as np
from sklearn.ensemble import IsolationForest

from .caracteristiques import NOMS_CARACTERISTIQUES, calculer_caracteristiques

HYPERPARAMETRES = {
    "n_estimators": 200,      # nombre d'arbres
    "contamination": "auto",  # pas d'hypothèse sur la proportion d'anomalies
    "max_samples": "auto",
    "random_state": 42,       # résultats reproductibles
}
SEUIL_ANOMALIE = 0.58  # au-delà, le log est considéré comme suspect


def entrainer(logs):
    """Entraîne un Isolation Forest sur une liste de logs. Retourne le modèle."""
    X = np.array(calculer_caracteristiques(logs), dtype=float)
    modele = IsolationForest(**HYPERPARAMETRES)
    modele.fit(X)
    return modele


def scorer(modele, logs):
    """
    Calcule un score d'anomalie entre 0 et 1 pour chaque log
    (plus il est proche de 1, plus le log est anormal).
    """
    if not logs:
        return []
    X = np.array(calculer_caracteristiques(logs), dtype=float)
    # score_samples renvoie l'opposé du score d'anomalie de l'article original
    return [round(float(s), 4) for s in -modele.score_samples(X)]


def entrainer_et_scorer(logs):
    """Raccourci : entraîne sur les logs puis les score. Retourne (modele, scores)."""
    modele = entrainer(logs)
    return modele, scorer(modele, logs)


def evaluer(scores, etiquettes, seuil=SEUIL_ANOMALIE):
    """
    Mesure la qualité de détection quand on connaît la vérité terrain
    (données simulées) : précision, rappel, F1.
    etiquettes : 1 = log issu d'une attaque simulée, 0 = log normal.
    """
    vp = sum(1 for s, e in zip(scores, etiquettes) if s >= seuil and e == 1)
    fp = sum(1 for s, e in zip(scores, etiquettes) if s >= seuil and e == 0)
    fn = sum(1 for s, e in zip(scores, etiquettes) if s < seuil and e == 1)
    precision = vp / (vp + fp) if vp + fp else 0.0
    rappel = vp / (vp + fn) if vp + fn else 0.0
    f1 = 2 * precision * rappel / (precision + rappel) if precision + rappel else 0.0
    return {"precision": round(precision, 3), "rappel": round(rappel, 3), "f1": round(f1, 3),
            "vraisPositifs": vp, "fauxPositifs": fp, "fauxNegatifs": fn}


__all__ = ["entrainer", "scorer", "entrainer_et_scorer", "evaluer",
           "HYPERPARAMETRES", "SEUIL_ANOMALIE", "NOMS_CARACTERISTIQUES"]
