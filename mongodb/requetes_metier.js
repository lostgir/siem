// ============================================================================
//  MINI SIEM - requetes_metier.js
//  22 requêtes MongoDB répondant aux besoins métier (chapitre 4 du rapport).
//  À exécuter APRÈS donnees_test.js, sur une base fraîchement créée :
//    docker exec siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet /scripts/requetes_metier.js
//
//  Couverture : CRUD (R1-R5), Recherche (R6-R9), Imbriqués/tableaux (R10-R12),
//  Relations $lookup (R13-R14), Agrégation (R15-R18), Performance (R19),
//  Sécurité (R20-R22).
//  Date de référence fixe (« maintenant » dans les données de test) pour que les
//  résultats soient identiques quel que soit le jour d'exécution.
// ============================================================================

db = db.getSiblingDB("siem");
const MAINTENANT = ISODate("2026-12-07T09:00:00Z");
const IL_Y_A_7_JOURS = new Date(MAINTENANT.getTime() - 7 * 24 * 3600 * 1000);
const IL_Y_A_24H = new Date(MAINTENANT.getTime() - 24 * 3600 * 1000);

function titre(num, categorie, besoin) {
  print("\n" + "=".repeat(78));
  print(`R${num} [${categorie}] ${besoin}`);
  print("=".repeat(78));
}
function afficher(curseurOuValeur) {
  const v = (curseurOuValeur && typeof curseurOuValeur.toArray === "function") ? curseurOuValeur.toArray() : curseurOuValeur;
  printjson(v);
}

// Références utilisées par plusieurs requêtes (recherchées par clé métier, pas par _id)
const nadia = db.utilisateurs.findOne({ login: "analyste" });           // analyste N2 Réseau
const admin = db.utilisateurs.findOne({ login: "admin" });
const srvWeb01 = db.serveurs.findOne({ nomHote: "srv-web-01" });
const regleR01 = db.regles_detection.findOne({ code: "R01" });

// ============================================================================
//  CRUD
// ============================================================================

titre(1, "CRUD - insertOne", "UC « Traiter une alerte » : le moteur de détection crée une nouvelle alerte de force brute SSH sur srv-web-01.");
const r1 = db.alertes.insertOne({
  titre: "Force brute SSH depuis 198.51.100.67 sur srv-web-01",
  description: "7 échecs d'authentification en 3 min (SSH, port 22).",
  dateCreation: MAINTENANT,
  severite: "HAUTE",
  statut: "NOUVELLE",
  scoreRisque: NumberInt(76),
  ipSource: "198.51.100.67",
  serveurId: srvWeb01._id,
  serveurNom: srvWeb01.nomHote,
  regle: { regleId: regleR01._id, code: "R01", nom: regleR01.nom, type: regleR01.type },
  analysteId: null,
  nbEvenements: NumberInt(7),
  preuves: [
    { logId: "0f6c1a52-8a3e-4d7b-9a51-2b7f3c9e1d01", horodatage: ISODate("2026-12-07T08:51:10Z"), login: "root", statut: "ECHEC", scoreIA: 0.61 },
    { logId: "0f6c1a52-8a3e-4d7b-9a51-2b7f3c9e1d02", horodatage: ISODate("2026-12-07T08:53:42Z"), login: "admin", statut: "ECHEC", scoreIA: 0.66 }
  ],
  suivis: [],
  dateCloture: null,
  cleDedup: "srv-web-01|198.51.100.67|2026-12-07",
  reglesDeclenchees: ["R01"],
  tags: ["ssh", "NL"]
});
afficher(r1);
const idNouvelleAlerte = r1.insertedId;

titre(2, "CRUD - insertMany", "UC « S'authentifier » : la plateforme enregistre en une fois plusieurs entrées du journal des accès.");
afficher(db.journal_acces.insertMany([
  { utilisateurId: nadia._id, login: nadia.login, role: nadia.role, horodatage: MAINTENANT, action: "CONNEXION",
    ressource: "/api/auth/login", methode: "POST", adresseIP: "10.40.0.14", resultat: "SUCCES", details: null },
  { utilisateurId: nadia._id, login: nadia.login, role: nadia.role, horodatage: new Date(MAINTENANT.getTime() + 60000),
    action: "CONSULTATION", ressource: "/api/alertes", methode: "GET", adresseIP: "10.40.0.14", resultat: "SUCCES", details: null },
  { utilisateurId: null, login: "inconnu", role: null, horodatage: new Date(MAINTENANT.getTime() + 120000), action: "CONNEXION",
    ressource: "/api/auth/login", methode: "POST", adresseIP: "10.30.9.66", resultat: "ECHEC", details: "Login inexistant" }
]));

titre(3, "CRUD - updateOne ($set, $push, $inc)", "UC « Traiter une alerte » : l'analyste Nadia prend en charge la nouvelle alerte (statut, affectation, historique).");
afficher(db.alertes.updateOne(
  { _id: idNouvelleAlerte, statut: "NOUVELLE" },             // garde : pas de double prise en charge
  {
    $set: { statut: "EN_COURS", analysteId: nadia._id },
    $push: { suivis: { date: MAINTENANT, analysteId: nadia._id, analysteLogin: nadia.login, action: "PRISE_EN_CHARGE",
                       ancienStatut: "NOUVELLE", nouveauStatut: "EN_COURS", commentaire: "Prise en charge, IP en cours d'analyse." } }
  }
));
// La règle qui a produit l'alerte voit son compteur de déclenchements augmenter
afficher(db.regles_detection.updateOne({ code: "R01" }, { $inc: { nbDeclenchements: 1 } }));

titre(4, "CRUD - updateMany", "UC « Gérer les IP suspectes » : bloquer toutes les IP non bloquées dont le score de réputation dépasse 75.");
afficher(db.ips_suspectes.updateMany(
  { bloquee: false, scoreReputation: { $gte: 75 } },
  { $set: { bloquee: true, dateBlocage: MAINTENANT }, $inc: { nbSignalements: 1 } }
));

titre(5, "CRUD - deleteOne", "UC « Gérer les IP suspectes » : l'administrateur supprime une IP suspecte dont la date d'expiration est dépassée.");
afficher(db.ips_suspectes.find({ dateExpiration: { $lt: MAINTENANT } }, { _id: 0, adresseIP: 1, dateExpiration: 1, motif: 1 }));
afficher(db.ips_suspectes.deleteOne({ dateExpiration: { $lt: MAINTENANT }, bloquee: false }));

// ============================================================================
//  RECHERCHE
// ============================================================================

titre(6, "Recherche - $in, $ne, tri, limite, projection", "UC « Consulter les alertes » : les 10 alertes CRITIQUES ou HAUTES non clôturées, les plus récentes d'abord.");
afficher(db.alertes.find(
  { severite: { $in: ["CRITIQUE", "HAUTE"] }, statut: { $nin: ["RESOLUE", "FAUX_POSITIF"] } },
  { _id: 0, titre: 1, severite: 1, statut: 1, scoreRisque: 1, dateCreation: 1 }
).sort({ dateCreation: -1 }).limit(10));

titre(7, "Recherche - $or, $and, $gte", "UC « Gérer les IP suspectes » : IP très dangereuses (score >= 85) OU signalées par l'IA et encore actives.");
afficher(db.ips_suspectes.find(
  { $or: [
      { scoreReputation: { $gte: 85 } },
      { $and: [{ origine: "IA" }, { dateExpiration: { $gte: MAINTENANT } }] }
  ] },
  { _id: 0, adresseIP: 1, pays: 1, scoreReputation: 1, origine: 1, bloquee: 1 }
).sort({ scoreReputation: -1 }));

titre(8, "Recherche - filtres combinés + projection", "UC « Gérer les serveurs » : serveurs de PRODUCTION de criticité CRITIQUE, triés par nom.");
afficher(db.serveurs.find(
  { environnement: "PRODUCTION", criticite: "CRITIQUE", statut: "ACTIF" },
  { _id: 0, nomHote: 1, adresseIP: 1, systemeExploitation: 1, localisation: 1 }
).sort({ nomHote: 1 }));

titre(9, "Recherche - $gte, $exists, tri multiple", "UC « Affecter une alerte » : analystes actifs de niveau 2 ou 3, par niveau décroissant (sans le hachage du mot de passe).");
afficher(db.utilisateurs.find(
  { role: "ANALYSTE", actif: true, niveau: { $gte: 2 }, specialite: { $exists: true } },
  { _id: 0, login: 1, prenom: 1, nom: 1, niveau: 1, specialite: 1 }
).sort({ niveau: -1, login: 1 }));

// ============================================================================
//  DOCUMENTS IMBRIQUÉS ET TABLEAUX
// ============================================================================

titre(10, "Imbriqués - $elemMatch", "UC « Gérer les serveurs » : serveurs exposant un service SSH sur le port standard 22 avec une version OpenSSH < 9.");
afficher(db.serveurs.find(
  { applications: { $elemMatch: { type: "SSH", port: 22, version: { $lt: "9" } } } },
  { _id: 0, nomHote: 1, "applications.$": 1 }               // projection positionnelle : seule l'application trouvée
));

titre(11, "Imbriqués - mise à jour dans un tableau (opérateur positionnel $)", "UC « Gérer les serveurs » : après correctif, mettre à jour la version d'OpenSSH de srv-web-01.");
afficher(db.serveurs.updateOne(
  { nomHote: "srv-web-01", "applications.type": "SSH" },
  { $set: { "applications.$.version": "9.6p1", "applications.$.dateMiseAJour": MAINTENANT } }
));
afficher(db.serveurs.findOne({ nomHote: "srv-web-01" }, { _id: 0, nomHote: 1, applications: 1 }));

titre(12, "Imbriqués - $elemMatch sur l'historique + $size", "UC « Superviser les analystes » : alertes classées FAUX_POSITIF par un analyste, avec le nombre d'étapes de suivi.");
afficher(db.alertes.aggregate([
  { $match: { suivis: { $elemMatch: { action: "CLOTURE", nouveauStatut: "FAUX_POSITIF" } } } },
  { $project: { _id: 0, titre: 1, nbSuivis: { $size: "$suivis" },
                cloturePar: { $arrayElemAt: ["$suivis.analysteLogin", -1] },
                justification: { $arrayElemAt: ["$suivis.commentaire", -1] } } }
]));

// ============================================================================
//  RELATIONS ($lookup)
// ============================================================================

titre(13, "Relations - $lookup alertes -> serveurs, utilisateurs", "UC « Consulter une alerte » : alertes en cours avec le détail du serveur et de l'analyste affecté.");
afficher(db.alertes.aggregate([
  { $match: { statut: "EN_COURS" } },
  { $lookup: { from: "serveurs", localField: "serveurId", foreignField: "_id", as: "serveur" } },
  { $lookup: { from: "utilisateurs", localField: "analysteId", foreignField: "_id", as: "analyste",
               pipeline: [{ $project: { _id: 0, login: 1, niveau: 1, specialite: 1 } }] } },
  { $unwind: "$serveur" },
  { $unwind: { path: "$analyste", preserveNullAndEmptyArrays: true } },
  { $project: { _id: 0, titre: 1, severite: 1, "serveur.nomHote": 1, "serveur.criticite": 1,
                "serveur.environnement": 1, analyste: 1 } },
  { $sort: { severite: 1 } }
]));

titre(14, "Relations - $lookup avec pipeline (règles -> alertes, modèles IA)", "UC « Gérer les règles » : pour chaque règle active, nombre d'alertes produites et modèle d'IA utilisé.");
afficher(db.regles_detection.aggregate([
  { $match: { active: true } },
  { $lookup: { from: "alertes", let: { idRegle: "$_id" }, as: "stats",
               pipeline: [ { $match: { $expr: { $eq: ["$regle.regleId", "$$idRegle"] } } },
                           { $group: { _id: null, nb: { $sum: 1 },
                                       fauxPositifs: { $sum: { $cond: [{ $eq: ["$statut", "FAUX_POSITIF"] }, 1, 0] } } } } ] } },
  { $lookup: { from: "modeles_ia", localField: "modeleId", foreignField: "_id", as: "modele" } },
  { $project: { _id: 0, code: 1, nom: 1, type: 1,
                nbAlertes: { $ifNull: [{ $first: "$stats.nb" }, 0] },
                fauxPositifs: { $ifNull: [{ $first: "$stats.fauxPositifs" }, 0] },
                modele: { $first: "$modele.version" } } },
  { $sort: { nbAlertes: -1, code: 1 } }
]));

// ============================================================================
//  AGRÉGATION (tableau de bord)
// ============================================================================

titre(15, "Agrégation - $group, $sort", "UC « Consulter le tableau de bord » : répartition des alertes par sévérité et par statut.");
afficher(db.alertes.aggregate([
  { $group: { _id: { severite: "$severite", statut: "$statut" }, nb: { $sum: 1 }, risqueMoyen: { $avg: "$scoreRisque" } } },
  { $group: { _id: "$_id.severite", total: { $sum: "$nb" },
              parStatut: { $push: { statut: "$_id.statut", nb: "$nb" } }, risqueMoyen: { $avg: "$risqueMoyen" } } },
  { $addFields: { ordre: { $indexOfArray: [["CRITIQUE", "HAUTE", "MOYENNE", "FAIBLE"], "$_id"] },
                  risqueMoyen: { $round: ["$risqueMoyen", 1] } } },
  { $sort: { ordre: 1 } },
  { $project: { ordre: 0 } }
]));

titre(16, "Agrégation - $unwind, $group, $project", "UC « Consulter le tableau de bord » : top 5 des IP sources les plus présentes dans les preuves des 7 derniers jours.");
afficher(db.alertes.aggregate([
  { $match: { dateCreation: { $gte: IL_Y_A_7_JOURS } } },
  { $unwind: "$preuves" },
  { $group: { _id: "$ipSource", evenements: { $sum: 1 }, echecs: { $sum: { $cond: [{ $eq: ["$preuves.statut", "ECHEC"] }, 1, 0] } },
              serveurs: { $addToSet: "$serveurNom" }, scoreIAMax: { $max: "$preuves.scoreIA" } } },
  { $sort: { evenements: -1 } },
  { $limit: 5 },
  { $project: { _id: 0, ip: "$_id", evenements: 1, echecs: 1, serveurs: 1, scoreIAMax: 1 } }
]));

titre(17, "Agrégation - temps moyen de résolution (MTTR)", "UC « Superviser les analystes » : temps moyen de traitement (en heures) et nombre d'alertes clôturées par analyste.");
afficher(db.alertes.aggregate([
  { $match: { statut: { $in: ["RESOLUE", "FAUX_POSITIF"] }, dateCloture: { $ne: null } } },
  { $group: { _id: "$analysteId", alertesCloturees: { $sum: 1 },
              dureeMoyenneMs: { $avg: { $subtract: ["$dateCloture", "$dateCreation"] } } } },
  { $lookup: { from: "utilisateurs", localField: "_id", foreignField: "_id", as: "a" } },
  { $project: { _id: 0, analyste: { $first: "$a.login" }, alertesCloturees: 1,
                mttrHeures: { $round: [{ $divide: ["$dureeMoyenneMs", 3600000] }, 1] } } },
  { $sort: { alertesCloturees: -1, mttrHeures: 1 } },
  { $limit: 8 }
]));

titre(18, "Agrégation - série temporelle ($dateToString)", "UC « Consulter le tableau de bord » : nombre d'alertes par jour sur les 7 derniers jours, dont critiques.");
afficher(db.alertes.aggregate([
  { $match: { dateCreation: { $gte: IL_Y_A_7_JOURS, $lte: MAINTENANT } } },
  { $group: { _id: { $dateToString: { format: "%Y-%m-%d", date: "$dateCreation", timezone: "+01:00" } },
              total: { $sum: 1 }, critiques: { $sum: { $cond: [{ $eq: ["$severite", "CRITIQUE"] }, 1, 0] } } } },
  { $sort: { _id: 1 } },
  { $project: { _id: 0, jour: "$_id", total: 1, critiques: 1 } }
]));

// ============================================================================
//  PERFORMANCE : explain() avant / après index
// ============================================================================

titre(19, "Performance - createIndex + explain()", "Requête la plus fréquente du tableau de bord : alertes NOUVELLES de sévérité HAUTE triées par date.");
function resumeExplain(exp) {
  const s = exp.executionStats;
  let etape = exp.queryPlanner.winningPlan;
  const etapes = [];
  while (etape) { etapes.push(etape.stage + (etape.indexName ? "(" + etape.indexName + ")" : "")); etape = etape.inputStage; }
  return { plan: etapes.join(" <- "), documentsRenvoyes: s.nReturned, documentsExamines: s.totalDocsExamined,
           clesIndexExaminees: s.totalKeysExamined, tempsMs: s.executionTimeMillis };
}
const filtreFrequent = { statut: "NOUVELLE", severite: "HAUTE" };
try { db.alertes.dropIndex("ix_statut_severite_date"); } catch (e) { /* index absent : normal au premier passage */ }
print("--- AVANT index ---");
afficher(resumeExplain(db.alertes.find(filtreFrequent).sort({ dateCreation: -1 }).explain("executionStats")));
db.alertes.createIndex({ statut: 1, severite: 1, dateCreation: -1 }, { name: "ix_statut_severite_date" });
print("--- APRÈS index { statut: 1, severite: 1, dateCreation: -1 } ---");
afficher(resumeExplain(db.alertes.find(filtreFrequent).sort({ dateCreation: -1 }).explain("executionStats")));

// ============================================================================
//  SÉCURITÉ (rôles et journalisation)
// ============================================================================

titre(20, "Sécurité - historique des connexions", "UC « Consulter le journal des accès » : connexions échouées à la plateforme sur les 7 derniers jours, par compte.");
afficher(db.journal_acces.aggregate([
  { $match: { action: "CONNEXION", resultat: "ECHEC", horodatage: { $gte: IL_Y_A_7_JOURS } } },
  { $group: { _id: "$login", echecs: { $sum: 1 }, ips: { $addToSet: "$adresseIP" }, dernier: { $max: "$horodatage" } } },
  { $sort: { echecs: -1 } },
  { $project: { _id: 0, login: "$_id", echecs: 1, ips: 1, dernier: 1 } }
]));

titre(21, "Sécurité - droits selon le rôle", "UC « S'authentifier » : comptes verrouillés ou désactivés, et tentatives d'accès refusées par contrôle des rôles.");
afficher(db.utilisateurs.find(
  { $or: [{ actif: false }, { tentativesEchouees: { $gte: 3 } }] },
  { _id: 0, login: 1, role: 1, actif: 1, tentativesEchouees: 1, derniereConnexion: 1 }   // jamais motDePasseHash
));
afficher(db.journal_acces.find(
  { resultat: "REFUSE" },
  { _id: 0, login: 1, role: 1, ressource: 1, methode: 1, details: 1, horodatage: 1 }
).sort({ horodatage: -1 }));

titre(22, "Sécurité - validation de schéma et protection contre l'injection", "Le SGBD refuse un document invalide (mot de passe en clair, rôle inconnu) ; une valeur contenant un opérateur est traitée comme une simple chaîne.");
try {
  db.utilisateurs.insertOne({ login: "pirate", nom: "X", prenom: "Y", email: "pirate@exemple.com",
                              motDePasseHash: "motdepasse123", role: "SUPERADMIN", actif: true,
                              tentativesEchouees: NumberInt(0), dateCreation: MAINTENANT });
  print("ERREUR : le document invalide a été accepté");
} catch (e) {
  print("Insertion refusée par le validateur $jsonSchema : " + e.errInfo.details.schemaRulesNotSatisfied.map(r => r.operatorName + " " + JSON.stringify((r.propertiesNotSatisfied || []).map(p => p.propertyName))).join(" ; "));
}
// Une saisie malveillante de type {"$ne": null} est neutralisée par $eq : elle est comparée littéralement
const saisieUtilisateur = { $ne: null };
print("Comptes trouvés avec { login: { $eq: saisie } } : " + db.utilisateurs.countDocuments({ login: { $eq: saisieUtilisateur } }));
print("(sans $eq, la même saisie aurait renvoyé : " + db.utilisateurs.countDocuments({ login: saisieUtilisateur }) + " comptes -> c'est pourquoi l'API valide les types)");

print("\nFin du script : 22 requêtes exécutées sans erreur.");
