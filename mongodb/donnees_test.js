// ============================================================================
//  MINI SIEM - donnees_test.js
//  Création de la base « siem » : collections, validation, index, données de test.
//  Fichier généré par outils/generer_donnees.py (données cohérentes avec Cassandra).
//
//  Exécution (Docker) :
//    docker exec -i siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet < mongodb/donnees_test.js
//  ou : mongosh "mongodb://root:RootSiem2026!@localhost:27017/admin" mongodb/donnees_test.js
//
//  Comptes de démonstration (mots de passe hachés avec bcrypt) :
//    admin / Admin@2026        (rôle ADMIN)
//    analyste / Analyste@2026  (rôle ANALYSTE)
// ============================================================================

db = db.getSiblingDB("siem");
db.dropDatabase();
print("Base siem réinitialisée");

// ---------------------------------------------------------------------------
// 1. Création des collections avec règles de validation ($jsonSchema)
// ---------------------------------------------------------------------------
const SEVERITES = ["FAIBLE", "MOYENNE", "HAUTE", "CRITIQUE"];

db.createCollection("utilisateurs", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["login", "nom", "prenom", "email", "motDePasseHash", "role", "actif", "tentativesEchouees", "dateCreation"],
    properties: {
      login: { bsonType: "string", pattern: "^[a-z0-9._-]{3,30}$", description: "minuscules, chiffres, . _ -" },
      email: { bsonType: "string", pattern: "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$" },
      motDePasseHash: { bsonType: "string", pattern: "^\\$2[aby]\\$\\d{2}\\$.{53}$", description: "hachage bcrypt obligatoire" },
      role: { enum: ["ADMIN", "ANALYSTE"] },
      actif: { bsonType: "bool" },
      tentativesEchouees: { bsonType: "int", minimum: 0 },
      niveau: { bsonType: "int", minimum: 1, maximum: 3 },
      specialite: { bsonType: "string" },
      dateCreation: { bsonType: "date" },
      derniereConnexion: { bsonType: ["date", "null"] }
    }
  } },
  validationLevel: "strict", validationAction: "error"
});

db.createCollection("serveurs", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["nomHote", "adresseIP", "systemeExploitation", "environnement", "criticite", "statut", "applications"],
    properties: {
      nomHote: { bsonType: "string", pattern: "^[a-z0-9-]+$" },
      adresseIP: { bsonType: "string", pattern: "^(\\d{1,3}\\.){3}\\d{1,3}$" },
      environnement: { enum: ["PRODUCTION", "PREPRODUCTION", "TEST"] },
      criticite: { enum: SEVERITES },
      statut: { enum: ["ACTIF", "MAINTENANCE", "HORS_SERVICE"] },
      applications: {
        bsonType: "array", maxItems: 50,
        items: {
          bsonType: "object", required: ["nom", "type", "port"],
          properties: {
            nom: { bsonType: "string" }, type: { bsonType: "string" }, version: { bsonType: "string" },
            port: { bsonType: "int", minimum: 1, maximum: 65535 }, actif: { bsonType: "bool" }
          }
        }
      }
    }
  } }
});

db.createCollection("ips_suspectes", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["adresseIP", "scoreReputation", "motif", "origine", "dateAjout", "bloquee"],
    properties: {
      adresseIP: { bsonType: "string", pattern: "^(\\d{1,3}\\.){3}\\d{1,3}$" },
      scoreReputation: { bsonType: ["double", "int"], minimum: 0, maximum: 100 },
      origine: { enum: ["LISTE_NOIRE", "IA", "MANUEL"] },
      bloquee: { bsonType: "bool" },
      dateAjout: { bsonType: "date" },
      dateExpiration: { bsonType: ["date", "null"] }
    }
  } }
});

db.createCollection("regles_detection", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["code", "nom", "type", "severite", "active", "createurId"],
    properties: {
      code: { bsonType: "string", pattern: "^R\\d{2,3}$" },
      type: { enum: ["SEUIL_ECHECS", "HORAIRE_INHABITUEL", "IP_LISTE_NOIRE", "ANOMALIE_IA"] },
      seuil: { bsonType: ["int", "null"], minimum: 1 },
      fenetreMinutes: { bsonType: ["int", "null"], minimum: 1 },
      severite: { enum: SEVERITES },
      active: { bsonType: "bool" },
      protocoles: { bsonType: "array", items: { bsonType: "string" } },
      exceptions: { bsonType: "array", items: { bsonType: "string" } },
      createurId: { bsonType: "objectId" },
      modeleId: { bsonType: ["objectId", "null"] }
    }
  } }
});

db.createCollection("modeles_ia", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["nom", "algorithme", "version", "caracteristiques", "seuilAnomalie", "dateEntrainement", "actif"],
    properties: {
      caracteristiques: { bsonType: "array", minItems: 1, items: { bsonType: "string" } },
      seuilAnomalie: { bsonType: ["double", "int"] },
      precision: { bsonType: ["double", "null"], minimum: 0, maximum: 1 },
      actif: { bsonType: "bool" }
    }
  } }
});

db.createCollection("alertes", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["titre", "dateCreation", "severite", "statut", "scoreRisque", "serveurId", "regle", "preuves", "suivis"],
    properties: {
      severite: { enum: SEVERITES },
      statut: { enum: ["NOUVELLE", "EN_COURS", "RESOLUE", "FAUX_POSITIF"] },
      scoreRisque: { bsonType: ["int", "double"], minimum: 0, maximum: 100 },
      serveurId: { bsonType: "objectId" },
      analysteId: { bsonType: ["objectId", "null"] },
      regle: {
        bsonType: "object", required: ["regleId", "code", "nom"],
        properties: { regleId: { bsonType: "objectId" }, code: { bsonType: "string" }, nom: { bsonType: "string" } }
      },
      preuves: {
        bsonType: "array", minItems: 1, maxItems: 20,
        items: { bsonType: "object", required: ["logId", "horodatage"],
                 properties: { logId: { bsonType: "string" }, horodatage: { bsonType: "date" } } }
      },
      suivis: {
        bsonType: "array",
        items: { bsonType: "object", required: ["date", "analysteId", "action", "nouveauStatut"],
                 properties: {
                   action: { enum: ["PRISE_EN_CHARGE", "COMMENTAIRE", "CHANGEMENT_STATUT", "CLOTURE", "REAFFECTATION"] },
                   nouveauStatut: { enum: ["NOUVELLE", "EN_COURS", "RESOLUE", "FAUX_POSITIF"] }
                 } }
      },
      dateCloture: { bsonType: ["date", "null"] }
    }
  } }
});

db.createCollection("journal_acces", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["login", "horodatage", "action", "ressource", "adresseIP", "resultat"],
    properties: {
      utilisateurId: { bsonType: ["objectId", "null"] },
      action: { enum: ["CONNEXION", "DECONNEXION", "CONSULTATION", "CREATION", "MODIFICATION", "SUPPRESSION", "ACCES_REFUSE"] },
      resultat: { enum: ["SUCCES", "ECHEC", "REFUSE"] },
      horodatage: { bsonType: "date" }
    }
  } }
});

// ---------------------------------------------------------------------------
// 2. Index prévus en conception
//    (l'index composé { statut, severite, dateCreation } des alertes est créé
//     dans requetes_metier.js pour comparer explain() avant / après)
// ---------------------------------------------------------------------------
db.utilisateurs.createIndex({ login: 1 }, { unique: true, name: "ux_login" });
db.utilisateurs.createIndex({ email: 1 }, { unique: true, name: "ux_email" });
db.utilisateurs.createIndex({ role: 1, actif: 1 }, { name: "ix_role_actif" });
db.serveurs.createIndex({ nomHote: 1 }, { unique: true, name: "ux_nomHote" });
db.serveurs.createIndex({ "applications.type": 1, "applications.port": 1 }, { name: "ix_app_type_port" });
db.ips_suspectes.createIndex({ adresseIP: 1 }, { unique: true, name: "ux_adresseIP" });
db.ips_suspectes.createIndex({ scoreReputation: -1 }, { name: "ix_score" });
db.regles_detection.createIndex({ code: 1 }, { unique: true, name: "ux_code" });
db.regles_detection.createIndex({ type: 1, active: 1 }, { name: "ix_type_active" });
db.alertes.createIndex({ cleDedup: 1 }, { unique: true, name: "ux_cleDedup" });   // pas de doublon d'alerte
db.alertes.createIndex({ serveurId: 1, dateCreation: -1 }, { name: "ix_serveur_date" });
db.alertes.createIndex({ analysteId: 1, statut: 1 }, { name: "ix_analyste_statut" });
db.alertes.createIndex({ ipSource: 1 }, { name: "ix_ip" });
db.journal_acces.createIndex({ utilisateurId: 1, horodatage: -1 }, { name: "ix_utilisateur_date" });
db.journal_acces.createIndex({ action: 1, resultat: 1, horodatage: -1 }, { name: "ix_action_resultat" });
// Conservation du journal pendant 1 an (index TTL)
db.journal_acces.createIndex({ horodatage: 1 }, { expireAfterSeconds: 31536000, name: "ttl_horodatage" });

// ---------------------------------------------------------------------------
// 3. Comptes MongoDB à privilèges minimaux (principe du moindre privilège)
//    - siem_app     : utilisé par l'application, lecture/écriture sur « siem » uniquement
//    - siem_lecteur : rôle personnalisé en lecture seule pour les tableaux de bord
// ---------------------------------------------------------------------------
if (db.getUser("siem_app")) db.dropUser("siem_app");
if (db.getUser("siem_lecteur")) db.dropUser("siem_lecteur");
if (db.getRole("lectureTableauBord")) db.dropRole("lectureTableauBord");
db.createUser({ user: "siem_app", pwd: "AppSiem2026!", roles: [{ role: "readWrite", db: "siem" }] });
db.createRole({
  role: "lectureTableauBord",
  privileges: [
    { resource: { db: "siem", collection: "alertes" }, actions: ["find"] },
    { resource: { db: "siem", collection: "serveurs" }, actions: ["find"] },
    { resource: { db: "siem", collection: "regles_detection" }, actions: ["find"] }
  ],
  roles: []
});
db.createUser({ user: "siem_lecteur", pwd: "LecteurSiem2026!", roles: ["lectureTableauBord"] });
print("Comptes siem_app et siem_lecteur créés");

// ---------------------------------------------------------------------------
// 4. Insertion des données de test
// ---------------------------------------------------------------------------

// utilisateurs : 22 documents
db.utilisateurs.insertMany([
  {
    _id: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    nom: "El Idrissi",
    prenom: "Youssef",
    email: "admin@siem-entreprise.local",
    motDePasseHash: "$2b$10$2ISo2cvpoY/PsBumfxeddu0lIODWALQ7G9oX7zE5E6feySK7xqQ3S",
    role: "ADMIN",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-01T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T16:00:00Z")
  },
  {
    _id: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    nom: "Benjelloun",
    prenom: "Karim",
    email: "k_benjelloun@siem-entreprise.local",
    motDePasseHash: "$2b$10$2ISo2cvpoY/PsBumfxeddu0lIODWALQ7G9oX7zE5E6feySK7xqQ3S",
    role: "ADMIN",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-04T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-03T22:00:00Z")
  },
  {
    _id: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    nom: "Alami",
    prenom: "Salma",
    email: "s_alami@siem-entreprise.local",
    motDePasseHash: "$2b$10$2ISo2cvpoY/PsBumfxeddu0lIODWALQ7G9oX7zE5E6feySK7xqQ3S",
    role: "ADMIN",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-07T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-06T19:00:00Z")
  },
  {
    _id: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    nom: "Tazi",
    prenom: "Mehdi",
    email: "m_tazi@siem-entreprise.local",
    motDePasseHash: "$2b$10$2ISo2cvpoY/PsBumfxeddu0lIODWALQ7G9oX7zE5E6feySK7xqQ3S",
    role: "ADMIN",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-10T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-02T14:00:00Z")
  },
  {
    _id: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    nom: "Bennani",
    prenom: "Nadia",
    email: "analyste@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-13T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T09:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Réseau"
  },
  {
    _id: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    nom: "Chraibi",
    prenom: "Omar",
    email: "o_chraibi@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-16T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T07:00:00Z"),
    niveau: NumberInt(3),
    specialite: "Forensique"
  },
  {
    _id: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    nom: "Fassi",
    prenom: "Imane",
    email: "i_fassi@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-19T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-03T11:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Web"
  },
  {
    _id: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    nom: "Berrada",
    prenom: "Amine",
    email: "a_berrada@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-22T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T18:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Systèmes Windows"
  },
  {
    _id: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    nom: "Ouazzani",
    prenom: "Hajar",
    email: "h_ouazzani@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-25T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T05:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Réseau"
  },
  {
    _id: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    nom: "Kettani",
    prenom: "Rachid",
    email: "r_kettani@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-09-28T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-07T08:00:00Z"),
    niveau: NumberInt(3),
    specialite: "Systèmes Linux"
  },
  {
    _id: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    nom: "Squalli",
    prenom: "Leila",
    email: "l_squalli@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-01T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-06T18:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Web"
  },
  {
    _id: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    nom: "Amrani",
    prenom: "Yassine",
    email: "y_amrani@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-04T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-06T20:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Systèmes Linux"
  },
  {
    _id: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    nom: "Sebti",
    prenom: "Zineb",
    email: "z_sebti@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-07T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-03T00:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Forensique"
  },
  {
    _id: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    nom: "Lahlou",
    prenom: "Taha",
    email: "t_lahlou@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-10T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T18:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Systèmes Windows"
  },
  {
    _id: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    nom: "Bouzidi",
    prenom: "Ghita",
    email: "g_bouzidi@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-13T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-06T06:00:00Z"),
    niveau: NumberInt(3),
    specialite: "Réseau"
  },
  {
    _id: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    nom: "Hajji",
    prenom: "Nabil",
    email: "n_hajji@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-16T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-05T12:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Systèmes Linux"
  },
  {
    _id: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    nom: "Zahraoui",
    prenom: "Fatima",
    email: "f_zahraoui@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-19T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-02T10:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Web"
  },
  {
    _id: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    nom: "Mansouri",
    prenom: "Badr",
    email: "b_mansouri@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-22T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-05T08:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Systèmes Windows"
  },
  {
    _id: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    nom: "Naciri",
    prenom: "Soukaina",
    email: "s_naciri@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-10-25T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T15:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Réseau"
  },
  {
    _id: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    nom: "Raji",
    prenom: "Walid",
    email: "w_raji@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: false,
    tentativesEchouees: NumberInt(5),
    dateCreation: ISODate("2026-10-28T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-03T12:00:00Z"),
    niveau: NumberInt(2),
    specialite: "Forensique"
  },
  {
    _id: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    nom: "Benkirane",
    prenom: "Chaimae",
    email: "c_benkirane@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: true,
    tentativesEchouees: NumberInt(2),
    dateCreation: ISODate("2026-10-31T08:00:00Z"),
    derniereConnexion: ISODate("2026-12-04T09:00:00Z"),
    niveau: NumberInt(1),
    specialite: "Web"
  },
  {
    _id: ObjectId("6ae994804ac87fc089be9c1c"),
    login: "j.filali",
    nom: "Filali",
    prenom: "Jalil",
    email: "j_filali@siem-entreprise.local",
    motDePasseHash: "$2b$10$ugkMtxjPSXVmBCV6rQGon.cgRLY1HTs1zt7FdWjAOXbNnZF.lYfme",
    role: "ANALYSTE",
    actif: false,
    tentativesEchouees: NumberInt(0),
    dateCreation: ISODate("2026-11-03T08:00:00Z"),
    derniereConnexion: ISODate("2026-10-15T16:30:00Z"),
    niveau: NumberInt(3),
    specialite: "Systèmes Windows"
  }
]);

// serveurs : 21 documents
db.serveurs.insertMany([
  {
    _id: ObjectId("6a97e59024114258751b4c83"),
    nomHote: "srv-web-01",
    adresseIP: "10.10.1.11",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "CRITIQUE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Site e-commerce",
        type: "WEB",
        version: "nginx 1.24",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-02T09:00:00Z")
  },
  {
    _id: ObjectId("6a993710a51149bbe060a724"),
    nomHote: "srv-web-02",
    adresseIP: "10.10.1.12",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "CRITIQUE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Portail clients",
        type: "WEB",
        version: "Apache 2.4.58",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "k.benjelloun",
    dateAjout: ISODate("2026-09-03T09:00:00Z")
  },
  {
    _id: ObjectId("6a9a8890b766ff10b437bdb5"),
    nomHote: "srv-db-01",
    adresseIP: "10.10.2.21",
    systemeExploitation: "Debian 12",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "CRITIQUE",
    statut: "ACTIF",
    applications: [
      {
        nom: "PostgreSQL",
        type: "BDD",
        version: "15.5",
        port: NumberInt(5432),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "9.2p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "s.alami",
    dateAjout: ISODate("2026-09-04T09:00:00Z")
  },
  {
    _id: ObjectId("6a9bda104f1a8a1d93d20470"),
    nomHote: "srv-db-02",
    adresseIP: "10.10.2.22",
    systemeExploitation: "Rocky Linux 9",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "MySQL",
        type: "BDD",
        version: "8.0.35",
        port: NumberInt(3306),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.7p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "m.tazi",
    dateAjout: ISODate("2026-09-05T09:00:00Z")
  },
  {
    _id: ObjectId("6a9d2b90d9090b8906555096"),
    nomHote: "srv-mail-01",
    adresseIP: "10.10.3.31",
    systemeExploitation: "Debian 12",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Dovecot IMAP",
        type: "MAIL",
        version: "2.3.19",
        port: NumberInt(993),
        actif: true
      },
      {
        nom: "Postfix SMTP",
        type: "MAIL",
        version: "3.7.6",
        port: NumberInt(587),
        actif: true
      },
      {
        nom: "Webmail Roundcube",
        type: "WEB",
        version: "1.6.5",
        port: NumberInt(443),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-06T09:00:00Z")
  },
  {
    _id: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    nomHote: "srv-vpn-01",
    adresseIP: "10.10.0.5",
    systemeExploitation: "pfSense 2.7",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "CRITIQUE",
    statut: "ACTIF",
    applications: [
      {
        nom: "OpenVPN",
        type: "VPN",
        version: "2.6.8",
        port: NumberInt(1194),
        actif: true
      }
    ],
    responsable: "k.benjelloun",
    dateAjout: ISODate("2026-09-07T09:00:00Z")
  },
  {
    _id: ObjectId("6a9fce907608d9425d111a9d"),
    nomHote: "srv-ad-01",
    adresseIP: "10.10.4.41",
    systemeExploitation: "Windows Server 2022",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "CRITIQUE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Active Directory",
        type: "ANNUAIRE",
        version: "2022",
        port: NumberInt(389),
        actif: true
      },
      {
        nom: "Bureau à distance",
        type: "RDP",
        version: "10.0",
        port: NumberInt(3389),
        actif: true
      }
    ],
    responsable: "s.alami",
    dateAjout: ISODate("2026-09-08T09:00:00Z")
  },
  {
    _id: ObjectId("6aa12010173714726c167229"),
    nomHote: "srv-ad-02",
    adresseIP: "10.10.4.42",
    systemeExploitation: "Windows Server 2022",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Active Directory (secours)",
        type: "ANNUAIRE",
        version: "2022",
        port: NumberInt(389),
        actif: true
      },
      {
        nom: "Bureau à distance",
        type: "RDP",
        version: "10.0",
        port: NumberInt(3389),
        actif: true
      }
    ],
    responsable: "m.tazi",
    dateAjout: ISODate("2026-09-09T09:00:00Z")
  },
  {
    _id: ObjectId("6aa27190e41686cd66160227"),
    nomHote: "srv-fs-01",
    adresseIP: "10.10.4.45",
    systemeExploitation: "Windows Server 2019",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Partage de fichiers",
        type: "SMB",
        version: "3.1.1",
        port: NumberInt(445),
        actif: true
      },
      {
        nom: "Bureau à distance",
        type: "RDP",
        version: "10.0",
        port: NumberInt(3389),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-10T09:00:00Z")
  },
  {
    _id: ObjectId("6aa3c3108df05f2595f19a51"),
    nomHote: "srv-erp-01",
    adresseIP: "10.10.5.51",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Odoo ERP",
        type: "WEB",
        version: "17.0",
        port: NumberInt(8069),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "k.benjelloun",
    dateAjout: ISODate("2026-09-11T09:00:00Z")
  },
  {
    _id: ObjectId("6aa51490de0279e17f9ac098"),
    nomHote: "srv-crm-01",
    adresseIP: "10.10.5.52",
    systemeExploitation: "Ubuntu Server 20.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "MOYENNE",
    statut: "ACTIF",
    applications: [
      {
        nom: "SuiteCRM",
        type: "WEB",
        version: "8.4",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.2p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "s.alami",
    dateAjout: ISODate("2026-09-12T09:00:00Z")
  },
  {
    _id: ObjectId("6aa666106ce9da661dcf884c"),
    nomHote: "srv-rh-01",
    adresseIP: "10.10.5.53",
    systemeExploitation: "Windows Server 2019",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Application RH",
        type: "WEB",
        version: "IIS 10",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "Bureau à distance",
        type: "RDP",
        version: "10.0",
        port: NumberInt(3389),
        actif: true
      }
    ],
    responsable: "m.tazi",
    dateAjout: ISODate("2026-09-13T09:00:00Z")
  },
  {
    _id: ObjectId("6aa7b790cd73de0081a0ba05"),
    nomHote: "srv-git-01",
    adresseIP: "10.10.6.61",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "GitLab",
        type: "WEB",
        version: "16.6",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-14T09:00:00Z")
  },
  {
    _id: ObjectId("6aa90910dde3a361c0099eba"),
    nomHote: "srv-ci-01",
    adresseIP: "10.10.6.62",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "MOYENNE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Jenkins",
        type: "WEB",
        version: "2.426",
        port: NumberInt(8080),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "k.benjelloun",
    dateAjout: ISODate("2026-09-15T09:00:00Z")
  },
  {
    _id: ObjectId("6aaa5a90e01c683e99a46df0"),
    nomHote: "srv-mon-01",
    adresseIP: "10.10.7.71",
    systemeExploitation: "Debian 12",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "MOYENNE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Zabbix",
        type: "WEB",
        version: "6.4",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "9.2p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "s.alami",
    dateAjout: ISODate("2026-09-16T09:00:00Z")
  },
  {
    _id: ObjectId("6aabac1065ed0de47db4304d"),
    nomHote: "srv-bkp-01",
    adresseIP: "10.10.7.72",
    systemeExploitation: "Windows Server 2022",
    environnement: "PRODUCTION",
    localisation: "Datacenter Rabat",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Veeam Backup",
        type: "SAUVEGARDE",
        version: "12.1",
        port: NumberInt(9392),
        actif: true
      },
      {
        nom: "Bureau à distance",
        type: "RDP",
        version: "10.0",
        port: NumberInt(3389),
        actif: true
      }
    ],
    responsable: "m.tazi",
    dateAjout: ISODate("2026-09-17T09:00:00Z")
  },
  {
    _id: ObjectId("6aacfd90864fa3f3eab06e9b"),
    nomHote: "srv-ftp-01",
    adresseIP: "10.10.8.81",
    systemeExploitation: "Debian 11",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "MOYENNE",
    statut: "ACTIF",
    applications: [
      {
        nom: "vsftpd",
        type: "FTP",
        version: "3.0.3",
        port: NumberInt(21),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.4p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-18T09:00:00Z")
  },
  {
    _id: ObjectId("6aae4f10d82fb0f1423674a6"),
    nomHote: "srv-dns-01",
    adresseIP: "10.10.0.53",
    systemeExploitation: "Debian 12",
    environnement: "PRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "HAUTE",
    statut: "ACTIF",
    applications: [
      {
        nom: "BIND",
        type: "DNS",
        version: "9.18",
        port: NumberInt(53),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "9.2p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "k.benjelloun",
    dateAjout: ISODate("2026-09-19T09:00:00Z")
  },
  {
    _id: ObjectId("6aafa09090624fe36b82e6c9"),
    nomHote: "srv-dev-01",
    adresseIP: "10.20.1.11",
    systemeExploitation: "Ubuntu Server 24.04",
    environnement: "TEST",
    localisation: "Datacenter Rabat",
    criticite: "FAIBLE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Serveur de développement",
        type: "WEB",
        version: "Node.js 20",
        port: NumberInt(3000),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "9.6p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "s.alami",
    dateAjout: ISODate("2026-09-20T09:00:00Z")
  },
  {
    _id: ObjectId("6ab0f210fb759e0fed1d9d16"),
    nomHote: "srv-test-01",
    adresseIP: "10.20.1.12",
    systemeExploitation: "Ubuntu Server 24.04",
    environnement: "TEST",
    localisation: "Datacenter Casablanca",
    criticite: "FAIBLE",
    statut: "ACTIF",
    applications: [
      {
        nom: "Recette e-commerce",
        type: "WEB",
        version: "nginx 1.24",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "9.6p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "m.tazi",
    dateAjout: ISODate("2026-09-21T09:00:00Z")
  },
  {
    _id: ObjectId("6ab243908350a73f7aac319f"),
    nomHote: "srv-preprod-01",
    adresseIP: "10.20.2.11",
    systemeExploitation: "Ubuntu Server 22.04",
    environnement: "PREPRODUCTION",
    localisation: "Datacenter Casablanca",
    criticite: "MOYENNE",
    statut: "MAINTENANCE",
    applications: [
      {
        nom: "Préproduction portail",
        type: "WEB",
        version: "Apache 2.4.58",
        port: NumberInt(443),
        actif: true
      },
      {
        nom: "OpenSSH",
        type: "SSH",
        version: "8.9p1",
        port: NumberInt(22),
        actif: true
      }
    ],
    responsable: "admin",
    dateAjout: ISODate("2026-09-22T09:00:00Z")
  }
]);

// modeles_ia : 3 documents
db.modeles_ia.insertMany([
  {
    _id: ObjectId("6abe2110a5a840f684e5a0a9"),
    nom: "Détection d'anomalies de connexion",
    algorithme: "IsolationForest",
    version: "IF-v1",
    caracteristiques: ["hors_horaires", "week_end", "echec", "utilisateur_inconnu", "ip_externe", "pays_etranger", "echecs_ip_10min"],
    seuilAnomalie: 0.65,
    hyperparametres: {
      n_estimators: NumberInt(100),
      contamination: 0.05,
      random_state: NumberInt(42)
    },
    dateEntrainement: ISODate("2026-10-01T09:00:00Z"),
    nbLogsEntrainement: NumberInt(412),
    precision: 0.71,
    rappel: 0.58,
    actif: false,
    commentaire: "Première version : sans les compteurs par IP, trop de faux négatifs."
  },
  {
    _id: ObjectId("6b04cc78670731f30fc4e0f4"),
    nom: "Détection d'anomalies de connexion",
    algorithme: "IsolationForest",
    version: "IF-v2",
    caracteristiques: ["hors_horaires", "week_end", "echec", "utilisateur_inconnu", "ip_externe", "pays_etranger", "echecs_ip_10min", "logins_distincts_ip_1h", "serveurs_distincts_ip_1h", "couple_login_ip_inedit", "habitude_horaire_login"],
    seuilAnomalie: 0.58,
    hyperparametres: {
      n_estimators: NumberInt(200),
      contamination: "auto",
      max_samples: "auto",
      random_state: NumberInt(42)
    },
    dateEntrainement: ISODate("2026-11-23T23:30:00Z"),
    nbLogsEntrainement: NumberInt(1023),
    precision: 0.702,
    rappel: 0.722,
    actif: true,
    commentaire: "Ajout des fenêtres glissantes (échecs 10 min, logins distincts 1 h).",
    f1: 0.711,
    tauxDetectionIncidents: 1.0
  },
  {
    _id: ObjectId("6b005260c30bbfc85ea0b860"),
    nom: "Essai Local Outlier Factor",
    algorithme: "LocalOutlierFactor",
    version: "LOF-test",
    caracteristiques: ["hors_horaires", "week_end", "echec", "utilisateur_inconnu", "ip_externe", "pays_etranger", "echecs_ip_10min", "logins_distincts_ip_1h", "serveurs_distincts_ip_1h", "couple_login_ip_inedit", "habitude_horaire_login"],
    seuilAnomalie: 1.5,
    hyperparametres: {
      n_neighbors: NumberInt(20)
    },
    dateEntrainement: ISODate("2026-11-20T14:00:00Z"),
    nbLogsEntrainement: NumberInt(655),
    precision: 0.64,
    rappel: 0.69,
    actif: false,
    commentaire: "Comparaison : plus lent et moins précis que l'Isolation Forest."
  }
]);

// regles_detection : 12 documents
db.regles_detection.insertMany([
  {
    _id: ObjectId("6aa263801f4f5dd7b0e8b84c"),
    code: "R01",
    nom: "Force brute SSH",
    description: "Au moins 5 échecs SSH depuis la même IP en 10 minutes",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(5),
    fenetreMinutes: NumberInt(10),
    plageHoraire: null,
    protocoles: ["SSH"],
    exceptions: [],
    severite: "HAUTE",
    active: true,
    createurId: ObjectId("6a96860051c9bc701e7ea419"),
    modeleId: null,
    dateCreation: ISODate("2026-09-10T08:00:00Z"),
    nbDeclenchements: NumberInt(7)
  },
  {
    _id: ObjectId("6aa3b5007615cff4981199df"),
    code: "R02",
    nom: "Force brute RDP",
    description: "Au moins 8 échecs RDP depuis la même IP en 15 minutes",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(8),
    fenetreMinutes: NumberInt(15),
    plageHoraire: null,
    protocoles: ["RDP"],
    exceptions: [],
    severite: "HAUTE",
    active: true,
    createurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    modeleId: null,
    dateCreation: ISODate("2026-09-11T08:00:00Z"),
    nbDeclenchements: NumberInt(5)
  },
  {
    _id: ObjectId("6aa506805f2a42fc5c086757"),
    code: "R03",
    nom: "Échecs d'authentification web",
    description: "Au moins 10 échecs HTTPS/IMAPS en 5 minutes",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(10),
    fenetreMinutes: NumberInt(5),
    plageHoraire: null,
    protocoles: ["HTTPS", "IMAPS"],
    exceptions: [],
    severite: "MOYENNE",
    active: true,
    createurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    modeleId: null,
    dateCreation: ISODate("2026-09-12T08:00:00Z"),
    nbDeclenchements: NumberInt(4)
  },
  {
    _id: ObjectId("6aa65800b2ad10b32ed4d802"),
    code: "R04",
    nom: "Attaque sur compte privilégié",
    description: "Au moins 3 échecs sur root/admin/administrator en 10 minutes",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(3),
    fenetreMinutes: NumberInt(10),
    plageHoraire: null,
    protocoles: ["SSH", "RDP", "TCP"],
    exceptions: [],
    severite: "CRITIQUE",
    active: true,
    createurId: ObjectId("6a96860051c9bc701e7ea419"),
    modeleId: null,
    dateCreation: ISODate("2026-09-13T08:00:00Z"),
    nbDeclenchements: NumberInt(4),
    loginsCibles: ["root", "admin", "administrator"]
  },
  {
    _id: ObjectId("6aa7a980f9969cfc2e053e5f"),
    code: "R05",
    nom: "Connexion hors horaires",
    description: "Connexion réussie entre 20h et 7h (heure locale)",
    type: "HORAIRE_INHABITUEL",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: "20:00-07:00",
    protocoles: [],
    exceptions: ["svc_backup", "zabbix", "deploy"],
    severite: "MOYENNE",
    active: true,
    createurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    modeleId: null,
    dateCreation: ISODate("2026-09-14T08:00:00Z"),
    nbDeclenchements: NumberInt(4)
  },
  {
    _id: ObjectId("6aa8fb00d46d3467dd6d3a36"),
    code: "R06",
    nom: "Activité le week-end sur serveur critique",
    description: "Connexion réussie le samedi ou le dimanche",
    type: "HORAIRE_INHABITUEL",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: "SAM-DIM",
    protocoles: [],
    exceptions: ["svc_backup", "zabbix"],
    severite: "FAIBLE",
    active: true,
    createurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    modeleId: null,
    dateCreation: ISODate("2026-09-15T08:00:00Z"),
    nbDeclenchements: NumberInt(1),
    criticiteMin: "CRITIQUE"
  },
  {
    _id: ObjectId("6aaa4c80055965d82b6e2642"),
    code: "R07",
    nom: "Tentative depuis une IP en liste noire",
    description: "Échec de connexion depuis une IP suspecte connue",
    type: "IP_LISTE_NOIRE",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: null,
    protocoles: [],
    exceptions: [],
    severite: "HAUTE",
    active: true,
    createurId: ObjectId("6aa2638039292d22e255accb"),
    modeleId: null,
    dateCreation: ISODate("2026-09-16T08:00:00Z"),
    nbDeclenchements: NumberInt(2)
  },
  {
    _id: ObjectId("6aab9e004bd066dce1df1f62"),
    code: "R08",
    nom: "Connexion réussie depuis une IP en liste noire",
    description: "Succès d'authentification depuis une IP suspecte",
    type: "IP_LISTE_NOIRE",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: null,
    protocoles: [],
    exceptions: [],
    severite: "CRITIQUE",
    active: true,
    createurId: ObjectId("6aa2638039292d22e255accb"),
    modeleId: null,
    dateCreation: ISODate("2026-09-17T08:00:00Z"),
    nbDeclenchements: NumberInt(1)
  },
  {
    _id: ObjectId("6aacef80b3af1014ca12a6f3"),
    code: "R09",
    nom: "Anomalie détectée par l'IA",
    description: "Score d'anomalie Isolation Forest >= 0,58",
    type: "ANOMALIE_IA",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: null,
    protocoles: [],
    exceptions: ["svc_backup", "zabbix"],
    severite: "MOYENNE",
    active: true,
    createurId: ObjectId("6a96860051c9bc701e7ea419"),
    modeleId: ObjectId("6b04cc78670731f30fc4e0f4"),
    dateCreation: ISODate("2026-09-18T08:00:00Z"),
    nbDeclenchements: NumberInt(6),
    seuilScore: 0.58
  },
  {
    _id: ObjectId("6aae41003640f77b5be72127"),
    code: "R10",
    nom: "Anomalie forte détectée par l'IA",
    description: "Score d'anomalie Isolation Forest >= 0,65",
    type: "ANOMALIE_IA",
    seuil: null,
    fenetreMinutes: null,
    plageHoraire: null,
    protocoles: [],
    exceptions: ["svc_backup", "zabbix"],
    severite: "HAUTE",
    active: true,
    createurId: ObjectId("6a96860051c9bc701e7ea419"),
    modeleId: ObjectId("6b04cc78670731f30fc4e0f4"),
    dateCreation: ISODate("2026-09-19T08:00:00Z"),
    nbDeclenchements: NumberInt(0),
    seuilScore: 0.65
  },
  {
    _id: ObjectId("6aaf9280eb215136b4281e11"),
    code: "R11",
    nom: "Force brute VPN",
    description: "Au moins 6 échecs VPN depuis la même IP en 30 minutes",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(6),
    fenetreMinutes: NumberInt(30),
    plageHoraire: null,
    protocoles: ["OPENVPN"],
    exceptions: [],
    severite: "MOYENNE",
    active: true,
    createurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    modeleId: null,
    dateCreation: ISODate("2026-09-20T08:00:00Z"),
    nbDeclenchements: NumberInt(2)
  },
  {
    _id: ObjectId("6ab0e400223d61db642e7bee"),
    code: "R12",
    nom: "Échecs FTP (désactivée)",
    description: "Règle en cours de réglage : trop de faux positifs",
    type: "SEUIL_ECHECS",
    seuil: NumberInt(15),
    fenetreMinutes: NumberInt(60),
    plageHoraire: null,
    protocoles: ["FTP"],
    exceptions: [],
    severite: "FAIBLE",
    active: false,
    createurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    modeleId: null,
    dateCreation: ISODate("2026-09-21T08:00:00Z"),
    nbDeclenchements: NumberInt(0)
  }
]);

// ips_suspectes : 22 documents
db.ips_suspectes.insertMany([
  {
    _id: ObjectId("6ad757c0f0452c8bbbe273b1"),
    adresseIP: "203.0.113.45",
    scoreReputation: 95.0,
    pays: "RU",
    motif: "Force brute SSH répétée",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-20T12:00:00Z"),
    dateExpiration: ISODate("2027-02-17T12:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-24T02:03:15Z"),
    tags: ["bruteforce"]
  },
  {
    _id: ObjectId("6ad8c56081ac23bbad296970"),
    adresseIP: "203.0.113.78",
    scoreReputation: 88.0,
    pays: "CN",
    motif: "Force brute RDP",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-21T14:00:00Z"),
    dateExpiration: ISODate("2027-02-18T14:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(3),
    derniereActivite: ISODate("2026-12-04T00:03:31Z"),
    tags: ["bruteforce"]
  },
  {
    _id: ObjectId("6ad9ecb049df8e6c7d875cee"),
    adresseIP: "198.51.100.23",
    scoreReputation: 82.0,
    pays: "BR",
    motif: "Password spraying sur la messagerie",
    origine: "IA",
    dateAjout: ISODate("2026-10-22T11:00:00Z"),
    dateExpiration: ISODate("2027-02-19T11:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-25T21:15:11Z"),
    tags: ["spraying"]
  },
  {
    _id: ObjectId("6adb3e309a5ccb4e5914c0f7"),
    adresseIP: "198.51.100.67",
    scoreReputation: 76.0,
    pays: "NL",
    motif: "Scan de ports et tentatives SSH",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-23T11:00:00Z"),
    dateExpiration: ISODate("2026-12-22T11:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-27T03:47:45Z"),
    tags: ["scan"]
  },
  {
    _id: ObjectId("6adc739048ace73c937398f9"),
    adresseIP: "192.0.2.77",
    scoreReputation: 91.0,
    pays: "CN",
    motif: "Bourrage d'identifiants (credential stuffing)",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-24T09:00:00Z"),
    dateExpiration: ISODate("2027-02-21T09:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-01T12:05:35Z"),
    tags: []
  },
  {
    _id: ObjectId("6addef40d106b497d1e86040"),
    adresseIP: "192.0.2.140",
    scoreReputation: 64.0,
    pays: "US",
    motif: "Nœud de sortie Tor",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-25T12:00:00Z"),
    dateExpiration: ISODate("2026-12-24T12:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-30T03:46:36Z"),
    tags: ["tor"]
  },
  {
    _id: ObjectId("6adf4ed0d62ed5c973bf7d46"),
    adresseIP: "203.0.113.12",
    scoreReputation: 70.0,
    pays: "VN",
    motif: "Tentatives FTP anonymes",
    origine: "MANUEL",
    dateAjout: ISODate("2026-10-26T13:00:00Z"),
    dateExpiration: ISODate("2026-12-25T13:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-29T01:36:04Z"),
    tags: [],
    signaleePar: ObjectId("6a9e6f00f3f49249dc28ff90")
  },
  {
    _id: ObjectId("6ae05a00a7210c8383b3416f"),
    adresseIP: "198.51.100.201",
    scoreReputation: 85.0,
    pays: "IR",
    motif: "Force brute VPN",
    origine: "IA",
    dateAjout: ISODate("2026-10-27T08:00:00Z"),
    dateExpiration: ISODate("2027-02-24T08:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(3),
    derniereActivite: ISODate("2026-12-06T20:57:49Z"),
    tags: ["bruteforce"]
  },
  {
    _id: ObjectId("6ae19d7054e542f830921bdf"),
    adresseIP: "203.0.113.199",
    scoreReputation: 58.0,
    pays: "UA",
    motif: "Connexions hors horaires inhabituelles",
    origine: "IA",
    dateAjout: ISODate("2026-10-28T07:00:00Z"),
    dateExpiration: ISODate("2026-12-27T07:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-02T01:46:00Z"),
    tags: []
  },
  {
    _id: ObjectId("6ae35f704931fe59c26910e0"),
    adresseIP: "192.0.2.18",
    scoreReputation: 79.0,
    pays: "NG",
    motif: "Phishing : identifiants volés réutilisés",
    origine: "MANUEL",
    dateAjout: ISODate("2026-10-29T15:00:00Z"),
    dateExpiration: ISODate("2026-12-28T15:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-02T19:22:43Z"),
    tags: [],
    signaleePar: ObjectId("6a9a7a808306d03bf38b2ffc")
  },
  {
    _id: ObjectId("6ae494d09c287a1dc7057d94"),
    adresseIP: "198.51.100.9",
    scoreReputation: 67.0,
    pays: "RO",
    motif: "Énumération de comptes",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-30T13:00:00Z"),
    dateExpiration: ISODate("2026-12-29T13:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-02T04:22:52Z"),
    tags: []
  },
  {
    _id: ObjectId("6ae5ae10ccf20418f607b85d"),
    adresseIP: "203.0.113.250",
    scoreReputation: 99.0,
    pays: "KP",
    motif: "Groupe APT connu (renseignement CTI)",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-10-31T09:00:00Z"),
    dateExpiration: ISODate("2027-02-28T09:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-01T01:33:07Z"),
    tags: ["apt"]
  },
  {
    _id: ObjectId("6ae6e37046fb5334664616e8"),
    adresseIP: "192.0.2.55",
    scoreReputation: 61.0,
    pays: "IN",
    motif: "Robot de scan web",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-11-01T07:00:00Z"),
    dateExpiration: ISODate("2026-12-31T07:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-04T15:17:00Z"),
    tags: ["scan"]
  },
  {
    _id: ObjectId("6ae89760d8684727daf65ed3"),
    adresseIP: "198.51.100.150",
    scoreReputation: 55.0,
    pays: "DE",
    motif: "Hébergeur abusif",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-11-02T14:00:00Z"),
    dateExpiration: ISODate("2027-01-01T14:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-05T08:04:13Z"),
    tags: []
  },
  {
    _id: ObjectId("6ae9a29042c027bc3dd07922"),
    adresseIP: "203.0.113.88",
    scoreReputation: 93.0,
    pays: "RU",
    motif: "Force brute sur comptes privilégiés",
    origine: "IA",
    dateAjout: ISODate("2026-11-03T09:00:00Z"),
    dateExpiration: ISODate("2027-03-03T09:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(3),
    derniereActivite: ISODate("2026-12-03T02:35:11Z"),
    tags: ["bruteforce"]
  },
  {
    _id: ObjectId("6aeb4870b04bddae1399ebe9"),
    adresseIP: "192.0.2.200",
    scoreReputation: 45.0,
    pays: "FR",
    motif: "Connexion VPN depuis un pays inhabituel",
    origine: "IA",
    dateAjout: ISODate("2026-11-04T15:00:00Z"),
    dateExpiration: ISODate("2027-01-03T15:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-11-26T02:01:00Z"),
    tags: []
  },
  {
    _id: ObjectId("6aec37801055574f61985631"),
    adresseIP: "198.51.100.33",
    scoreReputation: 87.0,
    pays: "CN",
    motif: "Force brute MySQL",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-11-05T08:00:00Z"),
    dateExpiration: ISODate("2027-03-05T08:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(3),
    derniereActivite: ISODate("2026-12-06T02:25:36Z"),
    tags: ["bruteforce"]
  },
  {
    _id: ObjectId("6aeda5204c8fa3004abeeaa9"),
    adresseIP: "203.0.113.5",
    scoreReputation: 52.0,
    pays: "TR",
    motif: "Tentatives web répétées",
    origine: "MANUEL",
    dateAjout: ISODate("2026-11-06T10:00:00Z"),
    dateExpiration: ISODate("2027-01-05T10:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(1),
    derniereActivite: null,
    tags: [],
    signaleePar: ObjectId("6a9a7a808306d03bf38b2ffc")
  },
  {
    _id: ObjectId("6aef20d01fc9325eb9c67f0a"),
    adresseIP: "192.0.2.99",
    scoreReputation: 73.0,
    pays: "PK",
    motif: "Password spraying RDP",
    origine: "IA",
    dateAjout: ISODate("2026-11-07T13:00:00Z"),
    dateExpiration: ISODate("2027-01-06T13:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(3),
    derniereActivite: ISODate("2026-12-07T05:46:32Z"),
    tags: ["spraying"]
  },
  {
    _id: ObjectId("6af02c00861cd6b592cfa076"),
    adresseIP: "198.51.100.88",
    scoreReputation: 40.0,
    pays: "US",
    motif: "Scanner de vulnérabilités (Shodan)",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-11-08T08:00:00Z"),
    dateExpiration: ISODate("2026-11-29T23:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(1),
    derniereActivite: null,
    tags: ["scan"]
  },
  {
    _id: ObjectId("6af18b90a6fc43dd294d3401"),
    adresseIP: "203.0.113.160",
    scoreReputation: 69.0,
    pays: "BR",
    motif: "Botnet Mirai",
    origine: "LISTE_NOIRE",
    dateAjout: ISODate("2026-11-09T09:00:00Z"),
    dateExpiration: ISODate("2027-01-08T09:00:00Z"),
    bloquee: true,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-07T00:10:17Z"),
    tags: []
  },
  {
    _id: ObjectId("6af2dd10aa48720172b104a7"),
    adresseIP: "192.0.2.230",
    scoreReputation: 48.0,
    pays: "SG",
    motif: "Activité suspecte signalée par un partenaire",
    origine: "MANUEL",
    dateAjout: ISODate("2026-11-10T09:00:00Z"),
    dateExpiration: ISODate("2027-01-09T09:00:00Z"),
    bloquee: false,
    nbSignalements: NumberInt(2),
    derniereActivite: ISODate("2026-12-05T03:09:00Z"),
    tags: [],
    signaleePar: ObjectId("6a9a7a808306d03bf38b2ffc")
  }
]);

// alertes : 36 documents
db.alertes.insertMany([
  {
    _id: ObjectId("6b04f0dbaf53fab16377e41c"),
    titre: "Force brute SSH depuis 203.0.113.45 sur srv-web-01",
    description: "9 échecs d'authentification en 3 min (SSH, port 22).",
    dateCreation: ISODate("2026-11-24T02:05:15Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "203.0.113.45",
    serveurId: ObjectId("6a97e59024114258751b4c83"),
    serveurNom: "srv-web-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6aa658009f19950499dd251d"),
    nbEvenements: NumberInt(9),
    preuves: [
      {
        logId: "7c2f3f78-2551-4f08-9ca7-0060d907248e",
        horodatage: ISODate("2026-11-24T02:00:00Z"),
        login: "pi",
        statut: "ECHEC",
        scoreIA: 0.6063
      },
      {
        logId: "723516a7-53fe-428e-8ba1-4b3d30b9135d",
        horodatage: ISODate("2026-11-24T02:00:32Z"),
        login: "ubuntu",
        statut: "ECHEC",
        scoreIA: 0.596
      },
      {
        logId: "6535277e-cd42-4d98-9625-0ee2602d4662",
        horodatage: ISODate("2026-11-24T02:01:06Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5491
      },
      {
        logId: "3b1e5070-d964-4b31-b767-c072d5114352",
        horodatage: ISODate("2026-11-24T02:01:20Z"),
        login: "oracle",
        statut: "ECHEC",
        scoreIA: 0.5569
      },
      {
        logId: "dca20155-428c-4308-a7f7-8beb7f81dc56",
        horodatage: ISODate("2026-11-24T02:01:24Z"),
        login: "test",
        statut: "ECHEC",
        scoreIA: 0.6186
      },
      {
        logId: "dbca2969-ef76-4588-83af-5cfe9e5b7391",
        horodatage: ISODate("2026-11-24T02:01:57Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.604
      },
      {
        logId: "7ddb334b-07d2-486c-a02f-95c7901dc8a4",
        horodatage: ISODate("2026-11-24T02:02:30Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6559
      },
      {
        logId: "272a1a94-6a44-491d-919e-ed18c0d96c6d",
        horodatage: ISODate("2026-11-24T02:02:50Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6515
      },
      {
        logId: "b9750018-ffc3-49f9-abda-f11cd2e37f38",
        horodatage: ISODate("2026-11-24T02:03:15Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.6593
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T02:11:15Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-24T02:34:15Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "9 événements corrélés, IP 203.0.113.45 (RU)."
      },
      {
        date: ISODate("2026-11-24T09:14:15Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-24T09:14:15Z"),
    cleDedup: "srv-web-01|203.0.113.45|2026-11-24",
    reglesDeclenchees: ["R01"],
    tags: ["RU", "ssh"]
  },
  {
    _id: ObjectId("6b0541b7a3dcf5d72e6a256f"),
    titre: "Anomalie détectée par l'IA : n.elamrani@srv-db-02 depuis 10.30.2.25",
    description: "1 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.60).",
    dateCreation: ISODate("2026-11-24T07:50:15Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(60),
    ipSource: "10.30.2.25",
    serveurId: ObjectId("6a9bda104f1a8a1d93d20470"),
    serveurNom: "srv-db-02",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "269de5d1-dcb3-4d7d-8234-efddaddc5401",
        horodatage: ISODate("2026-11-24T07:40:15Z"),
        login: "n.elamrani",
        statut: "ECHEC",
        scoreIA: 0.6001
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T08:50:15Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-24T10:50:15Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-24T10:50:15Z"),
    cleDedup: "srv-db-02|10.30.2.25|2026-11-24",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "ssh"]
  },
  {
    _id: ObjectId("6b0554521781863e077950b8"),
    titre: "Anomalie détectée par l'IA : o.benmoussa@srv-vpn-01 depuis 105.67.224.178",
    description: "1 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.61).",
    dateCreation: ISODate("2026-11-24T09:09:38Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(61),
    ipSource: "105.67.224.178",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6ae5a00016f4488157241955"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "20615b85-86cd-4ae5-9b01-02de820e8925",
        horodatage: ISODate("2026-11-24T08:59:38Z"),
        login: "o.benmoussa",
        statut: "SUCCES",
        scoreIA: 0.6101
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T10:09:38Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-24T12:09:38Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-24T12:09:38Z"),
    cleDedup: "srv-vpn-01|105.67.224.178|2026-11-24",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "openvpn"]
  },
  {
    _id: ObjectId("6b058b144590a5bb2aaa74e1"),
    titre: "Anomalie détectée par l'IA : i.tahiri@srv-vpn-01 depuis 196.200.179.234",
    description: "1 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.61).",
    dateCreation: ISODate("2026-11-24T13:03:16Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(61),
    ipSource: "196.200.179.234",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6aa658009f19950499dd251d"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "d625fe97-40fc-4f1b-9dbe-75b9cf176b34",
        horodatage: ISODate("2026-11-24T12:53:16Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.6101
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T14:03:16Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-24T16:03:16Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-24T16:03:16Z"),
    cleDedup: "srv-vpn-01|196.200.179.234|2026-11-24",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "openvpn"]
  },
  {
    _id: ObjectId("6b058cd30a768cae0ab76cb5"),
    titre: "Force brute RDP depuis 203.0.113.78 sur srv-ad-01",
    description: "10 échecs d'authentification en 3 min (RDP, port 3389).",
    dateCreation: ISODate("2026-11-24T13:10:43Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "203.0.113.78",
    serveurId: ObjectId("6a9fce907608d9425d111a9d"),
    serveurNom: "srv-ad-01",
    regle: {
      regleId: ObjectId("6aa3b5007615cff4981199df"),
      code: "R02",
      nom: "Force brute RDP",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ac20780d11745ad49889310"),
    nbEvenements: NumberInt(10),
    preuves: [
      {
        logId: "c7f3e64e-22c3-4e15-8bad-1c5e58b8fce4",
        horodatage: ISODate("2026-11-24T13:04:00Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.5822
      },
      {
        logId: "c9c62d45-f317-4bb0-9b8a-a85fcb0ad330",
        horodatage: ISODate("2026-11-24T13:04:39Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5841
      },
      {
        logId: "7f483760-b6bd-4845-b215-5353444a04ea",
        horodatage: ISODate("2026-11-24T13:05:17Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.6042
      },
      {
        logId: "50acd5f3-3acf-455a-875d-0d8f893011df",
        horodatage: ISODate("2026-11-24T13:05:34Z"),
        login: "backup",
        statut: "ECHEC",
        scoreIA: 0.5933
      },
      {
        logId: "7dffa17b-ed36-4fe1-9635-5dfd0950cfe8",
        horodatage: ISODate("2026-11-24T13:05:51Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5623
      },
      {
        logId: "265557e6-7283-4af9-9c6b-41581cc3f2c7",
        horodatage: ISODate("2026-11-24T13:06:22Z"),
        login: "backup",
        statut: "ECHEC",
        scoreIA: 0.6283
      },
      {
        logId: "ebf7e1c7-8c3c-4554-a50a-fc4ca5b7b85f",
        horodatage: ISODate("2026-11-24T13:06:48Z"),
        login: "backup",
        statut: "ECHEC",
        scoreIA: 0.6312
      },
      {
        logId: "3b082dcb-2c27-45dc-9a03-f8cf4ac5f495",
        horodatage: ISODate("2026-11-24T13:07:14Z"),
        login: "backup",
        statut: "ECHEC",
        scoreIA: 0.6376
      },
      {
        logId: "70990e85-abe1-400b-b55c-88b7dc9f7eef",
        horodatage: ISODate("2026-11-24T13:07:22Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.6196
      },
      {
        logId: "fd450ad8-5af4-4f2b-93b8-a64827ee2131",
        horodatage: ISODate("2026-11-24T13:07:43Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6009
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T13:20:43Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-24T14:12:43Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "10 événements corrélés, IP 203.0.113.78 (CN)."
      },
      {
        date: ISODate("2026-11-24T19:57:43Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-24T19:57:43Z"),
    cleDedup: "srv-ad-01|203.0.113.78|2026-11-24",
    reglesDeclenchees: ["R02"],
    tags: ["CN", "rdp"]
  },
  {
    _id: ObjectId("6b05b5dfa3cb291de29f0294"),
    titre: "Anomalie détectée par l'IA : o.benmoussa@srv-vpn-01 depuis 196.200.127.236",
    description: "1 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.60).",
    dateCreation: ISODate("2026-11-24T16:05:51Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(60),
    ipSource: "196.200.127.236",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "a16b28b1-6201-4d65-9e49-078a854241c3",
        horodatage: ISODate("2026-11-24T15:55:51Z"),
        login: "o.benmoussa",
        statut: "SUCCES",
        scoreIA: 0.5963
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-24T17:05:51Z"),
        analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
        analysteLogin: "i.fassi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-24T19:05:51Z"),
        analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
        analysteLogin: "i.fassi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-24T19:05:51Z"),
    cleDedup: "srv-vpn-01|196.200.127.236|2026-11-24",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "openvpn"]
  },
  {
    _id: ObjectId("6b069bb927ea1ebec2a087ad"),
    titre: "Force brute SSH depuis 10.30.1.40 sur srv-erp-01",
    description: "5 échecs d'authentification en 2 min (SSH, port 22) suivis d'une connexion RÉUSSIE.",
    dateCreation: ISODate("2026-11-25T08:26:33Z"),
    severite: "HAUTE",
    statut: "FAUX_POSITIF",
    scoreRisque: NumberInt(45),
    ipSource: "10.30.1.40",
    serveurId: ObjectId("6aa3c3108df05f2595f19a51"),
    serveurNom: "srv-erp-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6addb700bef7e268ffe976ab"),
    nbEvenements: NumberInt(6),
    preuves: [
      {
        logId: "d9db66bc-da15-40cd-b4eb-e9aea5ab55d2",
        horodatage: ISODate("2026-11-25T08:22:00Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.4973
      },
      {
        logId: "7253bfc1-0910-49a5-8eee-1fdcfa63145d",
        horodatage: ISODate("2026-11-25T08:22:48Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.503
      },
      {
        logId: "0fdb6846-a9f8-4790-8775-85bcb4162a1c",
        horodatage: ISODate("2026-11-25T08:23:03Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.5241
      },
      {
        logId: "3f323680-5281-424f-9dc8-647f093f06ec",
        horodatage: ISODate("2026-11-25T08:23:40Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.5388
      },
      {
        logId: "ca47cdd8-8fa4-410f-be13-0b115a7a7b20",
        horodatage: ISODate("2026-11-25T08:24:06Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.5627
      },
      {
        logId: "e1c9cc87-d7ae-4336-ab2f-359fed3d9107",
        horodatage: ISODate("2026-11-25T08:24:33Z"),
        login: "y.cherkaoui",
        statut: "SUCCES",
        scoreIA: 0.5165
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-25T09:51:33Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-25T10:39:33Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "6 événements corrélés, IP 10.30.1.40 (MA)."
      },
      {
        date: ISODate("2026-11-25T19:04:33Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "FAUX_POSITIF",
        commentaire: "Astreinte de l'équipe système, connexion légitime confirmée par téléphone."
      }
    ],
    dateCloture: ISODate("2026-11-25T19:04:33Z"),
    cleDedup: "srv-erp-01|10.30.1.40|2026-11-25",
    reglesDeclenchees: ["R01"],
    tags: ["MA", "ssh"]
  },
  {
    _id: ObjectId("6b0750cf97397ac8617cc7f1"),
    titre: "Échecs d'authentification web depuis 198.51.100.23 sur srv-mail-01",
    description: "12 échecs d'authentification en 2 min (IMAPS, port 993).",
    dateCreation: ISODate("2026-11-25T21:19:11Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(57),
    ipSource: "198.51.100.23",
    serveurId: ObjectId("6a9d2b90d9090b8906555096"),
    serveurNom: "srv-mail-01",
    regle: {
      regleId: ObjectId("6aa506805f2a42fc5c086757"),
      code: "R03",
      nom: "Échecs d'authentification web",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    nbEvenements: NumberInt(12),
    preuves: [
      {
        logId: "731f9452-c92a-462a-8ac3-18eb8169cca6",
        horodatage: ISODate("2026-11-25T21:13:00Z"),
        login: "ventes",
        statut: "ECHEC",
        scoreIA: 0.6063
      },
      {
        logId: "19403688-bc00-44d3-9654-8f835e2fcb06",
        horodatage: ISODate("2026-11-25T21:13:07Z"),
        login: "direction",
        statut: "ECHEC",
        scoreIA: 0.596
      },
      {
        logId: "b7669e62-a7dd-438a-8523-4b46b2bde3a3",
        horodatage: ISODate("2026-11-25T21:13:10Z"),
        login: "info",
        statut: "ECHEC",
        scoreIA: 0.5951
      },
      {
        logId: "d51ab20f-47ea-47ff-af89-c3f983b3331c",
        horodatage: ISODate("2026-11-25T21:13:23Z"),
        login: "ventes",
        statut: "ECHEC",
        scoreIA: 0.6096
      },
      {
        logId: "f551879d-6bce-4748-a726-ddeaa409dee4",
        horodatage: ISODate("2026-11-25T21:13:43Z"),
        login: "contact",
        statut: "ECHEC",
        scoreIA: 0.5572
      },
      {
        logId: "0037eebf-1ddf-4d9b-a6d6-ffa8ed31db92",
        horodatage: ISODate("2026-11-25T21:13:52Z"),
        login: "support",
        statut: "ECHEC",
        scoreIA: 0.6236
      },
      {
        logId: "20cd1c37-ed3a-4052-8371-522c9e43d170",
        horodatage: ISODate("2026-11-25T21:14:09Z"),
        login: "compta",
        statut: "ECHEC",
        scoreIA: 0.6134
      },
      {
        logId: "58200f64-ada1-442c-bab7-675955cc4da4",
        horodatage: ISODate("2026-11-25T21:14:29Z"),
        login: "direction",
        statut: "ECHEC",
        scoreIA: 0.6425
      },
      {
        logId: "557357e5-b6e4-47fa-8d56-1f0c60a9c958",
        horodatage: ISODate("2026-11-25T21:14:42Z"),
        login: "support",
        statut: "ECHEC",
        scoreIA: 0.65
      },
      {
        logId: "448fcc71-e070-42d9-b377-6b11df91a5b3",
        horodatage: ISODate("2026-11-25T21:14:51Z"),
        login: "rh",
        statut: "ECHEC",
        scoreIA: 0.6512
      },
      {
        logId: "26bb2b7d-330f-4bd7-91a5-494fbb9b9b86",
        horodatage: ISODate("2026-11-25T21:14:55Z"),
        login: "contact",
        statut: "ECHEC",
        scoreIA: 0.6775
      },
      {
        logId: "342c5004-9324-442b-9a9b-ccfe4bd233cc",
        horodatage: ISODate("2026-11-25T21:15:11Z"),
        login: "rh",
        statut: "ECHEC",
        scoreIA: 0.6851
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-25T22:33:11Z"),
        analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
        analysteLogin: "r.kettani",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-25T23:35:11Z"),
        analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
        analysteLogin: "r.kettani",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "12 événements corrélés, IP 198.51.100.23 (BR)."
      },
      {
        date: ISODate("2026-11-26T02:38:11Z"),
        analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
        analysteLogin: "r.kettani",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-26T02:38:11Z"),
    cleDedup: "srv-mail-01|198.51.100.23|2026-11-25",
    reglesDeclenchees: ["R03"],
    tags: ["BR", "imaps"]
  },
  {
    _id: ObjectId("6b07826e020f9ef58b2c7c08"),
    titre: "Force brute SSH depuis 198.51.100.33 sur srv-db-02",
    description: "8 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-11-26T00:50:54Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(75),
    ipSource: "198.51.100.33",
    serveurId: ObjectId("6a9bda104f1a8a1d93d20470"),
    serveurNom: "srv-db-02",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
    nbEvenements: NumberInt(8),
    preuves: [
      {
        logId: "ee01c54d-1c69-47fd-a585-ab74d961c7d4",
        horodatage: ISODate("2026-11-26T00:46:00Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5583
      },
      {
        logId: "a2c60eec-f23f-4f24-9d59-0a6a75822d5c",
        horodatage: ISODate("2026-11-26T00:46:10Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5503
      },
      {
        logId: "6c6e2814-6b77-4efe-8c9d-cc89742b1842",
        horodatage: ISODate("2026-11-26T00:46:31Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5419
      },
      {
        logId: "3423cc16-db41-4d10-b3c1-a18419e31b4e",
        horodatage: ISODate("2026-11-26T00:46:50Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.531
      },
      {
        logId: "4aff8c03-af3d-4baa-aa31-33e2737ba971",
        horodatage: ISODate("2026-11-26T00:47:17Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.5911
      },
      {
        logId: "142a6888-2af4-4cb5-9627-94ffe5393ccf",
        horodatage: ISODate("2026-11-26T00:47:22Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.61
      },
      {
        logId: "9c5da779-dcc7-434d-bb5c-c7fe3b4f61cb",
        horodatage: ISODate("2026-11-26T00:47:40Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5485
      },
      {
        logId: "21b2ec7a-0f90-4b3e-96c6-77aecd72d5cb",
        horodatage: ISODate("2026-11-26T00:47:54Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5616
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-26T01:14:54Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-26T03:14:54Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "8 événements corrélés, IP 198.51.100.33 (CN)."
      },
      {
        date: ISODate("2026-11-26T11:14:54Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Blocage géographique appliqué sur le VPN pour ce pays."
      }
    ],
    dateCloture: ISODate("2026-11-26T11:14:54Z"),
    cleDedup: "srv-db-02|198.51.100.33|2026-11-26",
    reglesDeclenchees: ["R01"],
    tags: ["CN", "ssh"]
  },
  {
    _id: ObjectId("6b07935443e99e9f183eccb5"),
    titre: "Connexion hors horaires : i.tahiri sur srv-vpn-01",
    description: "Connexion réussie de i.tahiri à 03h01 depuis 192.0.2.200 (FR).",
    dateCreation: ISODate("2026-11-26T02:03:00Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(86),
    ipSource: "192.0.2.200",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aa7a980f9969cfc2e053e5f"),
      code: "R05",
      nom: "Connexion hors horaires",
      type: "HORAIRE_INHABITUEL"
    },
    analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "311becea-e179-429a-b709-6cc212017502",
        horodatage: ISODate("2026-11-26T02:01:00Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.6329
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-26T02:10:00Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-26T03:33:00Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "1 événements corrélés, IP 192.0.2.200 (FR)."
      },
      {
        date: ISODate("2026-11-26T04:55:00Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "IP bloquée sur le pare-feu périmétrique, aucune connexion réussie constatée."
      }
    ],
    dateCloture: ISODate("2026-11-26T04:55:00Z"),
    cleDedup: "srv-vpn-01|192.0.2.200|2026-11-26",
    reglesDeclenchees: ["R05"],
    tags: ["FR", "compromission", "openvpn"]
  },
  {
    _id: ObjectId("6b08fd9dabf05eb858f84d31"),
    titre: "Force brute SSH depuis 198.51.100.67 sur srv-git-01",
    description: "7 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-11-27T03:48:45Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "198.51.100.67",
    serveurId: ObjectId("6aa7b790cd73de0081a0ba05"),
    serveurNom: "srv-git-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6acde5005071950eadec6f11"),
    nbEvenements: NumberInt(7),
    preuves: [
      {
        logId: "83b27886-3cc9-448d-ad34-49d42c74daa5",
        horodatage: ISODate("2026-11-27T03:46:00Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6185
      },
      {
        logId: "16f82cda-d872-43d5-96ba-5630e7b2f365",
        horodatage: ISODate("2026-11-27T03:46:33Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6312
      },
      {
        logId: "2feec406-84ce-451c-b156-743bf8e55183",
        horodatage: ISODate("2026-11-27T03:46:50Z"),
        login: "ubuntu",
        statut: "ECHEC",
        scoreIA: 0.6315
      },
      {
        logId: "d3fb8b1e-7bd4-4e84-95b9-730f94aee4ef",
        horodatage: ISODate("2026-11-27T03:47:08Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5612
      },
      {
        logId: "3065eb1e-ed78-4cdb-b178-7b6494a63629",
        horodatage: ISODate("2026-11-27T03:47:23Z"),
        login: "oracle",
        statut: "ECHEC",
        scoreIA: 0.6403
      },
      {
        logId: "69a9abd5-6226-45c6-a7a4-9f7b693d2ecf",
        horodatage: ISODate("2026-11-27T03:47:40Z"),
        login: "guest",
        statut: "ECHEC",
        scoreIA: 0.5861
      },
      {
        logId: "845fdb3a-7e71-4969-acbb-717c9cb1e795",
        horodatage: ISODate("2026-11-27T03:47:45Z"),
        login: "oracle",
        statut: "ECHEC",
        scoreIA: 0.6509
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-27T04:36:45Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-27T04:59:45Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "7 événements corrélés, IP 198.51.100.67 (NL)."
      },
      {
        date: ISODate("2026-11-27T10:23:45Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-27T10:23:45Z"),
    cleDedup: "srv-git-01|198.51.100.67|2026-11-27",
    reglesDeclenchees: ["R01"],
    tags: ["NL", "ssh"]
  },
  {
    _id: ObjectId("6b095803067edf5fe14d0ced"),
    titre: "Attaque sur compte privilégié depuis 203.0.113.88 sur srv-web-02",
    description: "6 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-11-27T10:14:27Z"),
    severite: "CRITIQUE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(95),
    ipSource: "203.0.113.88",
    serveurId: ObjectId("6a993710a51149bbe060a724"),
    serveurNom: "srv-web-02",
    regle: {
      regleId: ObjectId("6aa65800b2ad10b32ed4d802"),
      code: "R04",
      nom: "Attaque sur compte privilégié",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
    nbEvenements: NumberInt(6),
    preuves: [
      {
        logId: "13df58bc-8cb3-4da7-843f-da7721c7000c",
        horodatage: ISODate("2026-11-27T10:12:00Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5822
      },
      {
        logId: "5c5fb73d-e27e-454b-94fe-9f019cf16cbd",
        horodatage: ISODate("2026-11-27T10:12:09Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5841
      },
      {
        logId: "4895a7ed-644a-4f3c-8539-063a99d9bd5e",
        horodatage: ISODate("2026-11-27T10:12:19Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5682
      },
      {
        logId: "c5ecd675-8ec4-43d5-97e3-5420d6a19a15",
        horodatage: ISODate("2026-11-27T10:12:53Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5709
      },
      {
        logId: "caf027e0-75bb-41c6-ba88-6ba7ae67f97d",
        horodatage: ISODate("2026-11-27T10:13:14Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5588
      },
      {
        logId: "57617018-9cf3-4ea9-a29f-d2b1cf402a8b",
        horodatage: ISODate("2026-11-27T10:13:27Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5776
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-27T10:30:27Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-27T11:35:27Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "6 événements corrélés, IP 203.0.113.88 (RU)."
      },
      {
        date: ISODate("2026-11-27T15:10:27Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Blocage géographique appliqué sur le VPN pour ce pays."
      }
    ],
    dateCloture: ISODate("2026-11-27T15:10:27Z"),
    cleDedup: "srv-web-02|203.0.113.88|2026-11-27",
    reglesDeclenchees: ["R04"],
    tags: ["RU", "ssh"]
  },
  {
    _id: ObjectId("6b0aa38fda36334b55827502"),
    titre: "Force brute RDP depuis 10.30.1.31 sur srv-rh-01",
    description: "9 échecs d'authentification en 4 min (RDP, port 3389) suivis d'une connexion RÉUSSIE.",
    dateCreation: ISODate("2026-11-28T09:49:03Z"),
    severite: "HAUTE",
    statut: "FAUX_POSITIF",
    scoreRisque: NumberInt(45),
    ipSource: "10.30.1.31",
    serveurId: ObjectId("6aa666106ce9da661dcf884c"),
    serveurNom: "srv-rh-01",
    regle: {
      regleId: ObjectId("6aa3b5007615cff4981199df"),
      code: "R02",
      nom: "Force brute RDP",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
    nbEvenements: NumberInt(10),
    preuves: [
      {
        logId: "05dd49cd-1f07-4a85-9be3-de4b668f8f4d",
        horodatage: ISODate("2026-11-28T09:42:00Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.5671
      },
      {
        logId: "c2b0b3e8-5850-4e15-812c-2562b75885c1",
        horodatage: ISODate("2026-11-28T09:42:26Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.5881
      },
      {
        logId: "2c60138d-3426-4a7b-80e1-518ea8970ccb",
        horodatage: ISODate("2026-11-28T09:42:40Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6022
      },
      {
        logId: "978fdbdc-9fb8-49fb-8c6a-0db05f0d9ed7",
        horodatage: ISODate("2026-11-28T09:43:17Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.611
      },
      {
        logId: "a40db895-8193-41a5-8684-721fbafdea52",
        horodatage: ISODate("2026-11-28T09:43:50Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6159
      },
      {
        logId: "7969f420-5111-426b-8d23-4dd3c7ff7888",
        horodatage: ISODate("2026-11-28T09:44:18Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6245
      },
      {
        logId: "c2f4bc37-d847-4934-bea2-7dabbde2c032",
        horodatage: ISODate("2026-11-28T09:44:37Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6326
      },
      {
        logId: "c89b348d-c157-4d62-895d-e957bf119407",
        horodatage: ISODate("2026-11-28T09:45:07Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6482
      },
      {
        logId: "4d71cf75-3594-49bf-978b-c1f99eb7dd33",
        horodatage: ISODate("2026-11-28T09:45:45Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6588
      },
      {
        logId: "a1bd5a22-ad22-4573-8138-fc204ef6d7b3",
        horodatage: ISODate("2026-11-28T09:46:03Z"),
        login: "k.ziani",
        statut: "SUCCES",
        scoreIA: 0.629
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-28T11:02:03Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-28T12:46:03Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "10 événements corrélés, IP 10.30.1.31 (MA)."
      },
      {
        date: ISODate("2026-11-28T20:15:03Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "FAUX_POSITIF",
        commentaire: "L'utilisateur a confirmé avoir oublié son nouveau mot de passe : faux positif."
      }
    ],
    dateCloture: ISODate("2026-11-28T20:15:03Z"),
    cleDedup: "srv-rh-01|10.30.1.31|2026-11-28",
    reglesDeclenchees: ["R02"],
    tags: ["MA", "rdp"]
  },
  {
    _id: ObjectId("6b0aa949764030d54c6530b9"),
    titre: "Anomalie détectée par l'IA : l.mouline@srv-mon-01 depuis 10.30.3.14",
    description: "2 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.64).",
    dateCreation: ISODate("2026-11-28T10:13:29Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(64),
    ipSource: "10.30.3.14",
    serveurId: ObjectId("6aaa5a90e01c683e99a46df0"),
    serveurNom: "srv-mon-01",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6addb700bef7e268ffe976ab"),
    nbEvenements: NumberInt(2),
    preuves: [
      {
        logId: "53a25662-628a-4b4f-92da-204e4fe72662",
        horodatage: ISODate("2026-11-28T10:03:01Z"),
        login: "l.mouline",
        statut: "ECHEC",
        scoreIA: 0.6429
      },
      {
        logId: "b3b6dcd8-2db7-4ab6-8414-a1807311c167",
        horodatage: ISODate("2026-11-28T10:03:29Z"),
        login: "l.mouline",
        statut: "SUCCES",
        scoreIA: 0.6093
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-28T11:13:29Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-28T13:13:29Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-28T13:13:29Z"),
    cleDedup: "srv-mon-01|10.30.3.14|2026-11-28",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "https"]
  },
  {
    _id: ObjectId("6b0afa22af0adcbf77931d8e"),
    titre: "Anomalie détectée par l'IA : i.tahiri@srv-vpn-01 depuis 196.200.179.234",
    description: "4 connexion(s) jugée(s) anormale(s) par le modèle IF-v2 (score max 0.60).",
    dateCreation: ISODate("2026-11-28T15:58:26Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(60),
    ipSource: "196.200.179.234",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aacef80b3af1014ca12a6f3"),
      code: "R09",
      nom: "Anomalie détectée par l'IA",
      type: "ANOMALIE_IA"
    },
    analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    nbEvenements: NumberInt(4),
    preuves: [
      {
        logId: "362df574-7173-402d-8e44-7dccb0c01ca5",
        horodatage: ISODate("2026-11-28T08:29:02Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.5834
      },
      {
        logId: "020f76c3-802e-40ef-86ce-c5733133914b",
        horodatage: ISODate("2026-11-28T12:30:20Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.5846
      },
      {
        logId: "2f4568a4-b5ec-4cdc-b017-473ccf268ab9",
        horodatage: ISODate("2026-11-28T14:25:07Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.5922
      },
      {
        logId: "37bc24ee-8df5-4b1d-a54a-2e1ecdeaf6c0",
        horodatage: ISODate("2026-11-28T15:48:26Z"),
        login: "i.tahiri",
        statut: "SUCCES",
        scoreIA: 0.5956
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-28T16:58:26Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Vérification du comportement signalé par l'IA."
      },
      {
        date: ISODate("2026-11-28T18:58:26Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé."
      }
    ],
    dateCloture: ISODate("2026-11-28T18:58:26Z"),
    cleDedup: "srv-vpn-01|196.200.179.234|2026-11-28",
    reglesDeclenchees: ["R09"],
    tags: ["ia", "openvpn"]
  },
  {
    _id: ObjectId("6b0b5b3b14211bd0a389c196"),
    titre: "Force brute VPN depuis 198.51.100.201 sur srv-vpn-01",
    description: "8 échecs d'authentification en 13 min (OPENVPN, port 1194).",
    dateCreation: ISODate("2026-11-28T22:52:43Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "198.51.100.201",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aaf9280eb215136b4281e11"),
      code: "R11",
      nom: "Force brute VPN",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ae5a00016f4488157241955"),
    nbEvenements: NumberInt(8),
    preuves: [
      {
        logId: "7dcd83d7-8012-4e8b-8c79-dba4e5f90f66",
        horodatage: ISODate("2026-11-28T22:38:00Z"),
        login: "o.benmoussa",
        statut: "ECHEC",
        scoreIA: 0.6509
      },
      {
        logId: "418860a0-f31b-4456-8504-d9b1c17c0cfd",
        horodatage: ISODate("2026-11-28T22:40:55Z"),
        login: "i.tahiri",
        statut: "ECHEC",
        scoreIA: 0.6457
      },
      {
        logId: "acc4b6f4-e47c-4e3f-8c39-0d481fae047b",
        horodatage: ISODate("2026-11-28T22:43:11Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6278
      },
      {
        logId: "283e7760-584d-42cc-92fb-2db5c427876b",
        horodatage: ISODate("2026-11-28T22:44:25Z"),
        login: "o.benmoussa",
        statut: "ECHEC",
        scoreIA: 0.6415
      },
      {
        logId: "328912d5-1f33-4232-9ae6-74a098fd2097",
        horodatage: ISODate("2026-11-28T22:45:18Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6145
      },
      {
        logId: "ab6c2735-f9e7-41da-a12f-e4942ffa1cf2",
        horodatage: ISODate("2026-11-28T22:47:30Z"),
        login: "o.benmoussa",
        statut: "ECHEC",
        scoreIA: 0.62
      },
      {
        logId: "6c49db8a-4316-4b5f-8601-304c572ddf20",
        horodatage: ISODate("2026-11-28T22:49:09Z"),
        login: "vpnuser",
        statut: "ECHEC",
        scoreIA: 0.6564
      },
      {
        logId: "04d84a20-c24f-454c-9fa0-f280ccbf5b9c",
        horodatage: ISODate("2026-11-28T22:51:43Z"),
        login: "i.tahiri",
        statut: "ECHEC",
        scoreIA: 0.6284
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-29T00:12:43Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-29T00:49:43Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "8 événements corrélés, IP 198.51.100.201 (IR)."
      },
      {
        date: ISODate("2026-11-29T08:09:43Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-29T08:09:43Z"),
    cleDedup: "srv-vpn-01|198.51.100.201|2026-11-28",
    reglesDeclenchees: ["R11"],
    tags: ["IR", "openvpn"]
  },
  {
    _id: ObjectId("6b0b81c074f223429cb94a68"),
    titre: "Tentative depuis une IP en liste noire (203.0.113.12) sur srv-ftp-01",
    description: "6 tentatives depuis 203.0.113.12, IP présente dans la liste des IP suspectes.",
    dateCreation: ISODate("2026-11-29T01:37:04Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "203.0.113.12",
    serveurId: ObjectId("6aacfd90864fa3f3eab06e9b"),
    serveurNom: "srv-ftp-01",
    regle: {
      regleId: ObjectId("6aaa4c80055965d82b6e2642"),
      code: "R07",
      nom: "Tentative depuis une IP en liste noire",
      type: "IP_LISTE_NOIRE"
    },
    analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
    nbEvenements: NumberInt(6),
    preuves: [
      {
        logId: "e5043fae-8b41-4210-8f77-ccb9593d8e8c",
        horodatage: ISODate("2026-11-29T01:35:00Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6576
      },
      {
        logId: "3c4c3629-428b-40be-a6c4-c1f15ca04fb9",
        horodatage: ISODate("2026-11-29T01:35:08Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6323
      },
      {
        logId: "cadd04bc-a822-411d-bb3e-591c6f73e762",
        horodatage: ISODate("2026-11-29T01:35:22Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6326
      },
      {
        logId: "9175c66a-113b-40e7-9bd5-d8631e7a3e2e",
        horodatage: ISODate("2026-11-29T01:35:31Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6081
      },
      {
        logId: "17fc00d4-11b6-4330-9677-30577f62f372",
        horodatage: ISODate("2026-11-29T01:35:46Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.642
      },
      {
        logId: "0ea5ce16-8866-4de3-b56c-e89fee58d0c2",
        horodatage: ISODate("2026-11-29T01:36:04Z"),
        login: "ftp",
        statut: "ECHEC",
        scoreIA: 0.651
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-29T01:56:04Z"),
        analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
        analysteLogin: "l.squalli",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-29T02:54:04Z"),
        analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
        analysteLogin: "l.squalli",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "6 événements corrélés, IP 203.0.113.12 (VN)."
      },
      {
        date: ISODate("2026-11-29T08:29:04Z"),
        analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
        analysteLogin: "l.squalli",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-11-29T08:29:04Z"),
    cleDedup: "srv-ftp-01|203.0.113.12|2026-11-29",
    reglesDeclenchees: ["R07"],
    tags: ["VN", "ftp"]
  },
  {
    _id: ObjectId("6b0ca54c4268a581517f0572"),
    titre: "Connexion hors horaires : n.elamrani sur srv-db-01",
    description: "Connexion réussie de n.elamrani à 23h17 depuis 10.30.2.25 (MA).",
    dateCreation: ISODate("2026-11-29T22:21:00Z"),
    severite: "MOYENNE",
    statut: "FAUX_POSITIF",
    scoreRisque: NumberInt(45),
    ipSource: "10.30.2.25",
    serveurId: ObjectId("6a9a8890b766ff10b437bdb5"),
    serveurNom: "srv-db-01",
    regle: {
      regleId: ObjectId("6aa7a980f9969cfc2e053e5f"),
      code: "R05",
      nom: "Connexion hors horaires",
      type: "HORAIRE_INHABITUEL"
    },
    analysteId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "37f14ad2-68ca-45d1-bea6-594ccca912b8",
        horodatage: ISODate("2026-11-29T22:17:00Z"),
        login: "n.elamrani",
        statut: "SUCCES",
        scoreIA: 0.6046
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-29T23:07:00Z"),
        analysteId: ObjectId("6ad9c280ce1d62e05b4c8012"),
        analysteLogin: "b.mansouri",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-29T23:44:00Z"),
        analysteId: ObjectId("6ad9c280ce1d62e05b4c8012"),
        analysteLogin: "b.mansouri",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "1 événements corrélés, IP 10.30.2.25 (MA)."
      },
      {
        date: ISODate("2026-11-30T00:30:00Z"),
        analysteId: ObjectId("6ad9c280ce1d62e05b4c8012"),
        analysteLogin: "b.mansouri",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "FAUX_POSITIF",
        commentaire: "Astreinte de l'équipe système, connexion légitime confirmée par téléphone."
      }
    ],
    dateCloture: ISODate("2026-11-30T00:30:00Z"),
    cleDedup: "srv-db-01|10.30.2.25|2026-11-29",
    reglesDeclenchees: ["R05"],
    tags: ["MA", "ssh"]
  },
  {
    _id: ObjectId("6b0cf1d8a437b6d8e22fce59"),
    titre: "Tentative depuis une IP en liste noire (192.0.2.140) sur srv-ci-01",
    description: "5 tentatives depuis 192.0.2.140, IP présente dans la liste des IP suspectes.",
    dateCreation: ISODate("2026-11-30T03:47:36Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "192.0.2.140",
    serveurId: ObjectId("6aa90910dde3a361c0099eba"),
    serveurNom: "srv-ci-01",
    regle: {
      regleId: ObjectId("6aaa4c80055965d82b6e2642"),
      code: "R07",
      nom: "Tentative depuis une IP en liste noire",
      type: "IP_LISTE_NOIRE"
    },
    analysteId: ObjectId("6ad1d980406329bc65b00a2d"),
    nbEvenements: NumberInt(5),
    preuves: [
      {
        logId: "bc2d09ca-286a-4178-ba42-2131d8e1bbce",
        horodatage: ISODate("2026-11-30T03:45:00Z"),
        login: "ubuntu",
        statut: "ECHEC",
        scoreIA: 0.6464
      },
      {
        logId: "5694bece-19da-4fae-a396-313644645867",
        horodatage: ISODate("2026-11-30T03:45:37Z"),
        login: "pi",
        statut: "ECHEC",
        scoreIA: 0.6383
      },
      {
        logId: "6a653cc7-99c7-4c5e-8ab4-79f9a2a15109",
        horodatage: ISODate("2026-11-30T03:46:14Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5622
      },
      {
        logId: "e038d0b8-c43f-49a6-a9e2-9ca195e8a86b",
        horodatage: ISODate("2026-11-30T03:46:29Z"),
        login: "ubuntu",
        statut: "ECHEC",
        scoreIA: 0.6096
      },
      {
        logId: "19693d81-d92a-44f8-a461-7db9b33b790e",
        horodatage: ISODate("2026-11-30T03:46:36Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.5572
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-30T04:28:36Z"),
        analysteId: ObjectId("6ad1d980406329bc65b00a2d"),
        analysteLogin: "n.hajji",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-30T06:07:36Z"),
        analysteId: ObjectId("6ad1d980406329bc65b00a2d"),
        analysteLogin: "n.hajji",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "5 événements corrélés, IP 192.0.2.140 (US)."
      },
      {
        date: ISODate("2026-11-30T06:27:36Z"),
        analysteId: ObjectId("6ad1d980406329bc65b00a2d"),
        analysteLogin: "n.hajji",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-11-30T06:27:36Z"),
    cleDedup: "srv-ci-01|192.0.2.140|2026-11-30",
    reglesDeclenchees: ["R07"],
    tags: ["US", "ssh"]
  },
  {
    _id: ObjectId("6b0d50280b9009c12d4a50c7"),
    titre: "Activité le week-end sur serveur critique : r.bouhaddou sur srv-ad-01",
    description: "Connexion réussie de r.bouhaddou à 11h28 depuis 10.30.3.10 (MA).",
    dateCreation: ISODate("2026-11-30T10:30:00Z"),
    severite: "FAIBLE",
    statut: "FAUX_POSITIF",
    scoreRisque: NumberInt(38),
    ipSource: "10.30.3.10",
    serveurId: ObjectId("6a9fce907608d9425d111a9d"),
    serveurNom: "srv-ad-01",
    regle: {
      regleId: ObjectId("6aa8fb00d46d3467dd6d3a36"),
      code: "R06",
      nom: "Activité le week-end sur serveur critique",
      type: "HORAIRE_INHABITUEL"
    },
    analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "a2546f68-19e8-4abd-ae56-c5c83fdaf78a",
        horodatage: ISODate("2026-11-30T10:28:00Z"),
        login: "r.bouhaddou",
        statut: "SUCCES",
        scoreIA: 0.3298
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-30T11:12:00Z"),
        analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
        analysteLogin: "i.fassi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-30T12:02:00Z"),
        analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
        analysteLogin: "i.fassi",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "1 événements corrélés, IP 10.30.3.10 (MA)."
      },
      {
        date: ISODate("2026-11-30T18:16:00Z"),
        analysteId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
        analysteLogin: "i.fassi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "FAUX_POSITIF",
        commentaire: "Intervention planifiée validée par le responsable (ticket de changement) : faux positif."
      }
    ],
    dateCloture: ISODate("2026-11-30T18:16:00Z"),
    cleDedup: "srv-ad-01|10.30.3.10|2026-11-30",
    reglesDeclenchees: ["R06"],
    tags: ["MA", "rdp"]
  },
  {
    _id: ObjectId("6b0d8a28c2005a66cd2f018a"),
    titre: "Force brute RDP depuis 192.0.2.99 sur srv-fs-01",
    description: "9 échecs d'authentification en 3 min (RDP, port 3389).",
    dateCreation: ISODate("2026-11-30T14:37:28Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "192.0.2.99",
    serveurId: ObjectId("6aa27190e41686cd66160227"),
    serveurNom: "srv-fs-01",
    regle: {
      regleId: ObjectId("6aa3b5007615cff4981199df"),
      code: "R02",
      nom: "Force brute RDP",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ab62a00c5e818fac0433cbd"),
    nbEvenements: NumberInt(9),
    preuves: [
      {
        logId: "dfb689ad-f046-40ce-88b9-f02efeb7512e",
        horodatage: ISODate("2026-11-30T14:32:00Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.5892
      },
      {
        logId: "7821d674-90f7-40d4-85cd-a35f118748db",
        horodatage: ISODate("2026-11-30T14:32:39Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6447
      },
      {
        logId: "b2842288-7b15-4b7c-8826-71451d78dbe6",
        horodatage: ISODate("2026-11-30T14:33:12Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.6372
      },
      {
        logId: "b28a7de8-ad4b-4908-a89d-ac7e3103d679",
        horodatage: ISODate("2026-11-30T14:33:26Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6161
      },
      {
        logId: "28639bac-6989-4396-9e9d-d8292c83e506",
        horodatage: ISODate("2026-11-30T14:33:48Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.6144
      },
      {
        logId: "ce8f7d4c-187c-4e7b-b292-e81ed1129f33",
        horodatage: ISODate("2026-11-30T14:34:25Z"),
        login: "r.bouhaddou",
        statut: "ECHEC",
        scoreIA: 0.6435
      },
      {
        logId: "559363f4-36fc-48ec-9f56-8f8ade2b25c0",
        horodatage: ISODate("2026-11-30T14:34:58Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.5847
      },
      {
        logId: "b579f7a0-f127-48aa-b659-b0f57fe40f74",
        horodatage: ISODate("2026-11-30T14:35:18Z"),
        login: "y.cherkaoui",
        statut: "ECHEC",
        scoreIA: 0.6237
      },
      {
        logId: "e7af4413-e728-4cfa-bc39-d4c26a0222b0",
        horodatage: ISODate("2026-11-30T14:35:28Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.6226
      }
    ],
    suivis: [
      {
        date: ISODate("2026-11-30T14:56:28Z"),
        analysteId: ObjectId("6ab62a00c5e818fac0433cbd"),
        analysteLogin: "h.ouazzani",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-11-30T15:08:28Z"),
        analysteId: ObjectId("6ab62a00c5e818fac0433cbd"),
        analysteLogin: "h.ouazzani",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "9 événements corrélés, IP 192.0.2.99 (PK)."
      },
      {
        date: ISODate("2026-11-30T17:45:28Z"),
        analysteId: ObjectId("6ab62a00c5e818fac0433cbd"),
        analysteLogin: "h.ouazzani",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-11-30T17:45:28Z"),
    cleDedup: "srv-fs-01|192.0.2.99|2026-11-30",
    reglesDeclenchees: ["R02"],
    tags: ["PK", "rdp"]
  },
  {
    _id: ObjectId("6b0e24c36853d43d77e81cb3"),
    titre: "Attaque sur compte privilégié depuis 203.0.113.250 sur srv-web-01",
    description: "7 échecs d'authentification en 2 min (SSH, port 22) suivis d'une connexion RÉUSSIE.",
    dateCreation: ISODate("2026-12-01T01:37:07Z"),
    severite: "CRITIQUE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(100),
    ipSource: "203.0.113.250",
    serveurId: ObjectId("6a97e59024114258751b4c83"),
    serveurNom: "srv-web-01",
    regle: {
      regleId: ObjectId("6aa65800b2ad10b32ed4d802"),
      code: "R04",
      nom: "Attaque sur compte privilégié",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ac9f080af67d461e4163207"),
    nbEvenements: NumberInt(8),
    preuves: [
      {
        logId: "1205d372-d70e-4da6-8f5f-894db41270d0",
        horodatage: ISODate("2026-12-01T01:31:00Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5726
      },
      {
        logId: "07fbc6c7-d6a6-4c66-9419-8184e1efec02",
        horodatage: ISODate("2026-12-01T01:31:12Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5466
      },
      {
        logId: "c6bf597b-3ba7-4498-9824-aa14a3ae6891",
        horodatage: ISODate("2026-12-01T01:31:30Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.544
      },
      {
        logId: "a2e42021-c0e0-40ab-aea2-2ca73deb95a9",
        horodatage: ISODate("2026-12-01T01:31:53Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5448
      },
      {
        logId: "2fa2fefe-da10-4ff7-96d3-052c3eb4e914",
        horodatage: ISODate("2026-12-01T01:32:21Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5508
      },
      {
        logId: "f91af260-a35a-4dba-83a3-cfc29c051325",
        horodatage: ISODate("2026-12-01T01:32:25Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5889
      },
      {
        logId: "ba9f7934-02ae-43cd-9619-7d6b1d54eeaa",
        horodatage: ISODate("2026-12-01T01:32:46Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5576
      },
      {
        logId: "e3e8b22f-c21c-49e4-a23c-aa573a12aae1",
        horodatage: ISODate("2026-12-01T01:33:07Z"),
        login: "admin",
        statut: "SUCCES",
        scoreIA: 0.6219
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-01T02:31:07Z"),
        analysteId: ObjectId("6ac9f080af67d461e4163207"),
        analysteLogin: "t.lahlou",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-01T03:26:07Z"),
        analysteId: ObjectId("6ac9f080af67d461e4163207"),
        analysteLogin: "t.lahlou",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "8 événements corrélés, IP 203.0.113.250 (KP)."
      },
      {
        date: ISODate("2026-12-01T10:41:07Z"),
        analysteId: ObjectId("6ac9f080af67d461e4163207"),
        analysteLogin: "t.lahlou",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Accès SSH par mot de passe désactivé, authentification par clé uniquement."
      }
    ],
    dateCloture: ISODate("2026-12-01T10:41:07Z"),
    cleDedup: "srv-web-01|203.0.113.250|2026-12-01",
    reglesDeclenchees: ["R04"],
    tags: ["KP", "compromission", "ssh"]
  },
  {
    _id: ObjectId("6b0eb84bb8c40095374bea41"),
    titre: "Échecs d'authentification web depuis 192.0.2.77 sur srv-crm-01",
    description: "12 échecs d'authentification en 1 min (HTTPS, port 443).",
    dateCreation: ISODate("2026-12-01T12:06:35Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(56),
    ipSource: "192.0.2.77",
    serveurId: ObjectId("6aa51490de0279e17f9ac098"),
    serveurNom: "srv-crm-01",
    regle: {
      regleId: ObjectId("6aa506805f2a42fc5c086757"),
      code: "R03",
      nom: "Échecs d'authentification web",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6aa658009f19950499dd251d"),
    nbEvenements: NumberInt(12),
    preuves: [
      {
        logId: "7aaaa925-d966-46ea-8372-9f31760659de",
        horodatage: ISODate("2026-12-01T12:04:00Z"),
        login: "d.benali",
        statut: "ECHEC",
        scoreIA: 0.5945
      },
      {
        logId: "0198a04d-1d1f-4a54-a795-cde3e3a26b8a",
        horodatage: ISODate("2026-12-01T12:04:10Z"),
        login: "commercial",
        statut: "ECHEC",
        scoreIA: 0.6363
      },
      {
        logId: "a890a57a-1ee1-40a0-8012-0caaf1b51013",
        horodatage: ISODate("2026-12-01T12:04:23Z"),
        login: "s.bennis",
        statut: "ECHEC",
        scoreIA: 0.6014
      },
      {
        logId: "9b683ea3-e9a1-4bd3-b0e2-e2443be0d267",
        horodatage: ISODate("2026-12-01T12:04:32Z"),
        login: "s.bennis",
        statut: "ECHEC",
        scoreIA: 0.5652
      },
      {
        logId: "01a619d6-6c41-4004-a2d5-d52d81203047",
        horodatage: ISODate("2026-12-01T12:04:41Z"),
        login: "d.benali",
        statut: "ECHEC",
        scoreIA: 0.5619
      },
      {
        logId: "2fe2daf5-ae99-4ec5-b66c-9a6b1972b14d",
        horodatage: ISODate("2026-12-01T12:04:48Z"),
        login: "s.bennis",
        statut: "ECHEC",
        scoreIA: 0.567
      },
      {
        logId: "b9106bfa-0e53-4b97-b3a7-288394ded9a2",
        horodatage: ISODate("2026-12-01T12:05:01Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6168
      },
      {
        logId: "1143cc70-b635-446c-b60a-afba7e87c11c",
        horodatage: ISODate("2026-12-01T12:05:12Z"),
        login: "commercial",
        statut: "ECHEC",
        scoreIA: 0.6176
      },
      {
        logId: "9418693e-b3b4-4645-84ab-421a7e2087eb",
        horodatage: ISODate("2026-12-01T12:05:14Z"),
        login: "s.bennis",
        statut: "ECHEC",
        scoreIA: 0.5959
      },
      {
        logId: "e7940fad-aeba-4295-9d1d-e03b2882159a",
        horodatage: ISODate("2026-12-01T12:05:21Z"),
        login: "d.benali",
        statut: "ECHEC",
        scoreIA: 0.6347
      },
      {
        logId: "5a87da21-a8bd-40a8-a6fe-613ef98aabe2",
        horodatage: ISODate("2026-12-01T12:05:34Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6205
      },
      {
        logId: "23e53343-3e7f-468e-bed6-1d67b2c4112b",
        horodatage: ISODate("2026-12-01T12:05:35Z"),
        login: "commercial",
        statut: "ECHEC",
        scoreIA: 0.6449
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-01T12:19:35Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-01T13:07:35Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "12 événements corrélés, IP 192.0.2.77 (CN)."
      },
      {
        date: ISODate("2026-12-01T14:49:35Z"),
        analysteId: ObjectId("6aa658009f19950499dd251d"),
        analysteLogin: "analyste",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "IP bloquée sur le pare-feu périmétrique, aucune connexion réussie constatée."
      }
    ],
    dateCloture: ISODate("2026-12-01T14:49:35Z"),
    cleDedup: "srv-crm-01|192.0.2.77|2026-12-01",
    reglesDeclenchees: ["R03"],
    tags: ["CN", "https"]
  },
  {
    _id: ObjectId("6b0f790cf8027699d1296e57"),
    titre: "Connexion hors horaires : m.alaoui sur srv-erp-01",
    description: "Connexion réussie de m.alaoui à 02h46 depuis 203.0.113.199 (UA).",
    dateCreation: ISODate("2026-12-02T01:49:00Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(66),
    ipSource: "203.0.113.199",
    serveurId: ObjectId("6aa3c3108df05f2595f19a51"),
    serveurNom: "srv-erp-01",
    regle: {
      regleId: ObjectId("6aa7a980f9969cfc2e053e5f"),
      code: "R05",
      nom: "Connexion hors horaires",
      type: "HORAIRE_INHABITUEL"
    },
    analysteId: ObjectId("6addb700bef7e268ffe976ab"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "1448505a-8839-4348-9f8b-08266ee5357b",
        horodatage: ISODate("2026-12-02T01:46:00Z"),
        login: "m.alaoui",
        statut: "SUCCES",
        scoreIA: 0.6329
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-02T02:29:00Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-02T03:42:00Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "1 événements corrélés, IP 203.0.113.199 (UA)."
      },
      {
        date: ISODate("2026-12-02T05:15:00Z"),
        analysteId: ObjectId("6addb700bef7e268ffe976ab"),
        analysteLogin: "s.naciri",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-12-02T05:15:00Z"),
    cleDedup: "srv-erp-01|203.0.113.199|2026-12-02",
    reglesDeclenchees: ["R05"],
    tags: ["UA", "compromission", "https"]
  },
  {
    _id: ObjectId("6b0f9d94f00e17c5120e3487"),
    titre: "Force brute SSH depuis 198.51.100.9 sur srv-dns-01",
    description: "6 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-12-02T04:24:52Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(75),
    ipSource: "198.51.100.9",
    serveurId: ObjectId("6aae4f10d82fb0f1423674a6"),
    serveurNom: "srv-dns-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ac20780d11745ad49889310"),
    nbEvenements: NumberInt(6),
    preuves: [
      {
        logId: "a0460f4e-37ac-453d-9a97-b39a010e6d32",
        horodatage: ISODate("2026-12-02T04:21:00Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.569
      },
      {
        logId: "9af64b9f-20cd-4f00-9e6c-423f3803a2f9",
        horodatage: ISODate("2026-12-02T04:21:30Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5532
      },
      {
        logId: "d1d21ec5-8ac9-4ef8-957f-6c8f30785d4b",
        horodatage: ISODate("2026-12-02T04:22:01Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.6049
      },
      {
        logId: "5a8dd33d-8c3b-4aa7-8032-aa40e4e43716",
        horodatage: ISODate("2026-12-02T04:22:23Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.5729
      },
      {
        logId: "ebe6d909-615c-4bfa-801a-851f8c9639a0",
        horodatage: ISODate("2026-12-02T04:22:40Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.5993
      },
      {
        logId: "a28f7905-e433-4512-ab29-06cb32372973",
        horodatage: ISODate("2026-12-02T04:22:52Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5623
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-02T05:53:52Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-02T06:27:52Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "6 événements corrélés, IP 198.51.100.9 (RO)."
      },
      {
        date: ISODate("2026-12-02T13:07:52Z"),
        analysteId: ObjectId("6ac20780d11745ad49889310"),
        analysteLogin: "y.amrani",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-12-02T13:07:52Z"),
    cleDedup: "srv-dns-01|198.51.100.9|2026-12-02",
    reglesDeclenchees: ["R01"],
    tags: ["RO", "ssh"]
  },
  {
    _id: ObjectId("6b10703f05fd1b8f243041ac"),
    titre: "Connexion réussie depuis une IP en liste noire (192.0.2.18) sur srv-mail-01",
    description: "5 tentatives depuis 192.0.2.18, IP présente dans la liste des IP suspectes ; une connexion a réussi.",
    dateCreation: ISODate("2026-12-02T19:23:43Z"),
    severite: "CRITIQUE",
    statut: "EN_COURS",
    scoreRisque: NumberInt(100),
    ipSource: "192.0.2.18",
    serveurId: ObjectId("6a9d2b90d9090b8906555096"),
    serveurNom: "srv-mail-01",
    regle: {
      regleId: ObjectId("6aab9e004bd066dce1df1f62"),
      code: "R08",
      nom: "Connexion réussie depuis une IP en liste noire",
      type: "IP_LISTE_NOIRE"
    },
    analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    nbEvenements: NumberInt(5),
    preuves: [
      {
        logId: "56474de9-090f-4016-a9e7-3af48f5528fa",
        horodatage: ISODate("2026-12-02T19:21:00Z"),
        login: "direction",
        statut: "ECHEC",
        scoreIA: 0.6063
      },
      {
        logId: "f35ab704-edb7-4e2c-9527-a7eccc20b5e9",
        horodatage: ISODate("2026-12-02T19:21:26Z"),
        login: "direction",
        statut: "ECHEC",
        scoreIA: 0.6002
      },
      {
        logId: "dabf13f7-c10d-47fe-9854-aff17da8e765",
        horodatage: ISODate("2026-12-02T19:22:01Z"),
        login: "compta",
        statut: "ECHEC",
        scoreIA: 0.5438
      },
      {
        logId: "073feec1-7346-4db9-853e-ed44fe03c593",
        horodatage: ISODate("2026-12-02T19:22:31Z"),
        login: "compta",
        statut: "ECHEC",
        scoreIA: 0.5868
      },
      {
        logId: "2d52c816-0eba-4dca-8ac8-054499c94f03",
        horodatage: ISODate("2026-12-02T19:22:43Z"),
        login: "admin",
        statut: "SUCCES",
        scoreIA: 0.6316
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-02T20:52:43Z"),
        analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
        analysteLogin: "r.kettani",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-02T21:58:43Z"),
        analysteId: ObjectId("6aba1e803d6c51e370eb9a0a"),
        analysteLogin: "r.kettani",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "5 événements corrélés, IP 192.0.2.18 (NG)."
      }
    ],
    dateCloture: null,
    cleDedup: "srv-mail-01|192.0.2.18|2026-12-02",
    reglesDeclenchees: ["R08"],
    tags: ["NG", "compromission", "imaps"]
  },
  {
    _id: ObjectId("6b10d64f66b275d6bacd6312"),
    titre: "Attaque sur compte privilégié depuis 203.0.113.88 sur srv-db-01",
    description: "6 échecs d'authentification en 2 min (SSH, port 22).",
    dateCreation: ISODate("2026-12-03T02:39:11Z"),
    severite: "CRITIQUE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(95),
    ipSource: "203.0.113.88",
    serveurId: ObjectId("6a9a8890b766ff10b437bdb5"),
    serveurNom: "srv-db-01",
    regle: {
      regleId: ObjectId("6aa65800b2ad10b32ed4d802"),
      code: "R04",
      nom: "Attaque sur compte privilégié",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
    nbEvenements: NumberInt(6),
    preuves: [
      {
        logId: "9a76ae4d-471a-4144-bf90-647df3a9bb81",
        horodatage: ISODate("2026-12-03T02:33:00Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.6153
      },
      {
        logId: "d3fd7ad1-3957-4d69-8d9f-9e3a9e2bbe90",
        horodatage: ISODate("2026-12-03T02:33:20Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5397
      },
      {
        logId: "12368bd1-17bb-40e8-ab86-fb3745ed6447",
        horodatage: ISODate("2026-12-03T02:33:34Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5458
      },
      {
        logId: "9d4dd268-a3c3-4146-8d67-ac31d204c341",
        horodatage: ISODate("2026-12-03T02:34:12Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.5471
      },
      {
        logId: "60f061a5-402e-4df5-a89b-826450af5f26",
        horodatage: ISODate("2026-12-03T02:34:44Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.5924
      },
      {
        logId: "c3a10a3a-9ffc-4b72-a212-47e26a92ac5c",
        horodatage: ISODate("2026-12-03T02:35:11Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5448
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-03T02:44:11Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-03T03:49:11Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "6 événements corrélés, IP 203.0.113.88 (RU)."
      },
      {
        date: ISODate("2026-12-03T04:29:11Z"),
        analysteId: ObjectId("6ad5ce00ffb88309fadb8908"),
        analysteLogin: "f.zahraoui",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-12-03T04:29:11Z"),
    cleDedup: "srv-db-01|203.0.113.88|2026-12-03",
    reglesDeclenchees: ["R04"],
    tags: ["RU", "ssh"]
  },
  {
    _id: ObjectId("6b118141ffe579326171f2aa"),
    titre: "Échecs d'authentification web depuis 10.30.2.18 sur srv-git-01",
    description: "11 échecs d'authentification en 5 min (HTTPS, port 443) suivis d'une connexion RÉUSSIE.",
    dateCreation: ISODate("2026-12-03T14:48:33Z"),
    severite: "MOYENNE",
    statut: "FAUX_POSITIF",
    scoreRisque: NumberInt(45),
    ipSource: "10.30.2.18",
    serveurId: ObjectId("6aa7b790cd73de0081a0ba05"),
    serveurNom: "srv-git-01",
    regle: {
      regleId: ObjectId("6aa506805f2a42fc5c086757"),
      code: "R03",
      nom: "Échecs d'authentification web",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    nbEvenements: NumberInt(12),
    preuves: [
      {
        logId: "8a6f82b2-5df3-45c4-97ed-90d28a3c4739",
        horodatage: ISODate("2026-12-03T14:40:00Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.5592
      },
      {
        logId: "55cd571d-fe72-47a9-b5e6-3ba74bf87a59",
        horodatage: ISODate("2026-12-03T14:40:26Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.5756
      },
      {
        logId: "35047d56-63df-4a33-b058-041038862f8d",
        horodatage: ISODate("2026-12-03T14:41:12Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.5881
      },
      {
        logId: "b6e0948b-afee-4c54-9c04-6c927d5ef30a",
        horodatage: ISODate("2026-12-03T14:41:38Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.5952
      },
      {
        logId: "ed169740-67e0-420e-b40a-bd0a0220ac62",
        horodatage: ISODate("2026-12-03T14:41:59Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6021
      },
      {
        logId: "080dd8b2-8bb9-4d5f-8a10-6eb9b07fe4e6",
        horodatage: ISODate("2026-12-03T14:42:25Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6091
      },
      {
        logId: "b68a0e90-a2f6-47d9-8369-ca3dd89f3813",
        horodatage: ISODate("2026-12-03T14:42:50Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6175
      },
      {
        logId: "1ac75811-7c16-49c2-880e-8e6d049a706b",
        horodatage: ISODate("2026-12-03T14:43:40Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6284
      },
      {
        logId: "4d321919-19b6-44a2-8e34-db192498c4dc",
        horodatage: ISODate("2026-12-03T14:43:54Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.637
      },
      {
        logId: "d8c82b54-f4be-4093-8754-db05b244ebb9",
        horodatage: ISODate("2026-12-03T14:44:31Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6491
      },
      {
        logId: "a4eecd05-1b6f-4241-a622-968c5e2ea444",
        horodatage: ISODate("2026-12-03T14:45:00Z"),
        login: "a.saidi",
        statut: "ECHEC",
        scoreIA: 0.6584
      },
      {
        logId: "d2d9ab90-246a-4b2f-bdc4-4dd1bcd98d94",
        horodatage: ISODate("2026-12-03T14:45:33Z"),
        login: "a.saidi",
        statut: "SUCCES",
        scoreIA: 0.6306
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-03T15:40:33Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-03T16:20:33Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "12 événements corrélés, IP 10.30.2.18 (MA)."
      },
      {
        date: ISODate("2026-12-03T21:30:33Z"),
        analysteId: ObjectId("6ab23580c4a334bfc6cd75e9"),
        analysteLogin: "a.berrada",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "FAUX_POSITIF",
        commentaire: "L'utilisateur a confirmé avoir oublié son nouveau mot de passe : faux positif."
      }
    ],
    dateCloture: ISODate("2026-12-03T21:30:33Z"),
    cleDedup: "srv-git-01|10.30.2.18|2026-12-03",
    reglesDeclenchees: ["R03"],
    tags: ["MA", "https"]
  },
  {
    _id: ObjectId("6b12044319b58ec232c6b738"),
    titre: "Force brute RDP depuis 203.0.113.78 sur srv-ad-02",
    description: "9 échecs d'authentification en 2 min (RDP, port 3389).",
    dateCreation: ISODate("2026-12-04T00:07:31Z"),
    severite: "HAUTE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(76),
    ipSource: "203.0.113.78",
    serveurId: ObjectId("6aa12010173714726c167229"),
    serveurNom: "srv-ad-02",
    regle: {
      regleId: ObjectId("6aa3b5007615cff4981199df"),
      code: "R02",
      nom: "Force brute RDP",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6acde5005071950eadec6f11"),
    nbEvenements: NumberInt(9),
    preuves: [
      {
        logId: "3c582cfa-5021-4be2-b9cf-84b9483bfdcc",
        horodatage: ISODate("2026-12-04T00:01:00Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.5583
      },
      {
        logId: "f1e6999c-2ca4-4f90-9505-a6ffd0531e02",
        horodatage: ISODate("2026-12-04T00:01:25Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.5905
      },
      {
        logId: "083c6c60-4542-4610-a369-2541f06188d9",
        horodatage: ISODate("2026-12-04T00:01:55Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5312
      },
      {
        logId: "370f0a39-acd4-442e-bdd0-b5b3d135ad54",
        horodatage: ISODate("2026-12-04T00:02:03Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.5729
      },
      {
        logId: "69b9e91a-25c5-4441-b81e-0c42651f8e52",
        horodatage: ISODate("2026-12-04T00:02:09Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5308
      },
      {
        logId: "5d205dbb-5192-4757-8fea-36fdfa130981",
        horodatage: ISODate("2026-12-04T00:02:22Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.6118
      },
      {
        logId: "9873166c-bb52-4d05-81d5-ff73ea579f55",
        horodatage: ISODate("2026-12-04T00:02:36Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.5888
      },
      {
        logId: "106dd3c1-21b3-446a-8d7f-2fabcaf72597",
        horodatage: ISODate("2026-12-04T00:03:03Z"),
        login: "svc_sql",
        statut: "ECHEC",
        scoreIA: 0.628
      },
      {
        logId: "38838baa-4a57-442b-9faa-8e7941e244ca",
        horodatage: ISODate("2026-12-04T00:03:31Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.593
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-04T01:14:31Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-04T02:14:31Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "9 événements corrélés, IP 203.0.113.78 (CN)."
      },
      {
        date: ISODate("2026-12-04T12:05:31Z"),
        analysteId: ObjectId("6acde5005071950eadec6f11"),
        analysteLogin: "g.bouzidi",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours."
      }
    ],
    dateCloture: ISODate("2026-12-04T12:05:31Z"),
    cleDedup: "srv-ad-02|203.0.113.78|2026-12-04",
    reglesDeclenchees: ["R02"],
    tags: ["CN", "rdp"]
  },
  {
    _id: ObjectId("6b12d9e46ed82d78c91199d9"),
    titre: "Échecs d'authentification web depuis 192.0.2.55 sur srv-web-02",
    description: "11 échecs d'authentification en 1 min (HTTPS, port 443).",
    dateCreation: ISODate("2026-12-04T15:19:00Z"),
    severite: "HAUTE",
    statut: "EN_COURS",
    scoreRisque: NumberInt(76),
    ipSource: "192.0.2.55",
    serveurId: ObjectId("6a993710a51149bbe060a724"),
    serveurNom: "srv-web-02",
    regle: {
      regleId: ObjectId("6aa506805f2a42fc5c086757"),
      code: "R03",
      nom: "Échecs d'authentification web",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
    nbEvenements: NumberInt(11),
    preuves: [
      {
        logId: "77be31d9-89a4-4163-87be-364c54f0213b",
        horodatage: ISODate("2026-12-04T15:16:00Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.5822
      },
      {
        logId: "1e401561-ae4d-46e3-b46b-be4729304100",
        horodatage: ISODate("2026-12-04T15:16:03Z"),
        login: "client",
        statut: "ECHEC",
        scoreIA: 0.5841
      },
      {
        logId: "2866b637-b856-481a-a525-be84b0831a0a",
        horodatage: ISODate("2026-12-04T15:16:12Z"),
        login: "client",
        statut: "ECHEC",
        scoreIA: 0.6042
      },
      {
        logId: "f95bedcf-222c-44b1-9b4e-0123cbaa552c",
        horodatage: ISODate("2026-12-04T15:16:21Z"),
        login: "demo",
        statut: "ECHEC",
        scoreIA: 0.6339
      },
      {
        logId: "e8372332-1760-4b62-a299-96020147c7b2",
        horodatage: ISODate("2026-12-04T15:16:29Z"),
        login: "test",
        statut: "ECHEC",
        scoreIA: 0.6333
      },
      {
        logId: "c18f037f-95b5-43ea-bbf0-eeff74aec9a5",
        horodatage: ISODate("2026-12-04T15:16:32Z"),
        login: "client",
        statut: "ECHEC",
        scoreIA: 0.6309
      },
      {
        logId: "971ce5e2-65df-47f0-8924-10f06a37398e",
        horodatage: ISODate("2026-12-04T15:16:41Z"),
        login: "test",
        statut: "ECHEC",
        scoreIA: 0.586
      },
      {
        logId: "d35f8f58-d9e9-4591-9c6d-487779c29c84",
        horodatage: ISODate("2026-12-04T15:16:43Z"),
        login: "test",
        statut: "ECHEC",
        scoreIA: 0.6297
      },
      {
        logId: "012c7893-722e-4d83-b20c-fa7cf8905468",
        horodatage: ISODate("2026-12-04T15:16:53Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6127
      },
      {
        logId: "22698ad9-89cf-4e84-b31c-57f42a65b12c",
        horodatage: ISODate("2026-12-04T15:16:59Z"),
        login: "client",
        statut: "ECHEC",
        scoreIA: 0.6509
      },
      {
        logId: "e6cd5a02-08cc-4369-9215-dd22d7a18c2a",
        horodatage: ISODate("2026-12-04T15:17:00Z"),
        login: "client",
        statut: "ECHEC",
        scoreIA: 0.6576
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-04T15:58:00Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-04T16:14:00Z"),
        analysteId: ObjectId("6aaa4c80c88b28756bad6be2"),
        analysteLogin: "o.chraibi",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "11 événements corrélés, IP 192.0.2.55 (IN)."
      }
    ],
    dateCloture: null,
    cleDedup: "srv-web-02|192.0.2.55|2026-12-04",
    reglesDeclenchees: ["R03"],
    tags: ["IN", "https"]
  },
  {
    _id: ObjectId("6b138100e07094e8fecb12ca"),
    titre: "Connexion hors horaires : h.idrissi sur srv-git-01",
    description: "Connexion réussie de h.idrissi à 04h09 depuis 192.0.2.230 (SG).",
    dateCreation: ISODate("2026-12-05T03:12:00Z"),
    severite: "MOYENNE",
    statut: "RESOLUE",
    scoreRisque: NumberInt(67),
    ipSource: "192.0.2.230",
    serveurId: ObjectId("6aa7b790cd73de0081a0ba05"),
    serveurNom: "srv-git-01",
    regle: {
      regleId: ObjectId("6aa7a980f9969cfc2e053e5f"),
      code: "R05",
      nom: "Connexion hors horaires",
      type: "HORAIRE_INHABITUEL"
    },
    analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
    nbEvenements: NumberInt(1),
    preuves: [
      {
        logId: "c54ab738-9923-414d-bc61-c16ff8d17b4f",
        horodatage: ISODate("2026-12-05T03:09:00Z"),
        login: "h.idrissi",
        statut: "SUCCES",
        scoreIA: 0.6785
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-05T04:26:00Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-05T05:42:00Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "1 événements corrélés, IP 192.0.2.230 (SG)."
      },
      {
        date: ISODate("2026-12-05T12:36:00Z"),
        analysteId: ObjectId("6ac5fc0002f0ee99731c9452"),
        analysteLogin: "z.sebti",
        action: "CLOTURE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "RESOLUE",
        commentaire: "Compte ciblé vérifié : mot de passe changé par précaution et MFA activé."
      }
    ],
    dateCloture: ISODate("2026-12-05T12:36:00Z"),
    cleDedup: "srv-git-01|192.0.2.230|2026-12-05",
    reglesDeclenchees: ["R05"],
    tags: ["SG", "compromission", "https"]
  },
  {
    _id: ObjectId("6b13c66da6bd5390299d2ca0"),
    titre: "Force brute SSH depuis 198.51.100.150 sur srv-test-01",
    description: "5 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-12-05T08:08:13Z"),
    severite: "HAUTE",
    statut: "EN_COURS",
    scoreRisque: NumberInt(77),
    ipSource: "198.51.100.150",
    serveurId: ObjectId("6ab0f210fb759e0fed1d9d16"),
    serveurNom: "srv-test-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6ae5a00016f4488157241955"),
    nbEvenements: NumberInt(5),
    preuves: [
      {
        logId: "ea96f943-2a2f-497e-805a-56f0ec7dce24",
        horodatage: ISODate("2026-12-05T08:03:00Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.6482
      },
      {
        logId: "a83beb74-911c-4e89-ace3-975ac0db1cd0",
        horodatage: ISODate("2026-12-05T08:03:29Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.6487
      },
      {
        logId: "87c78bf2-4b55-4839-861a-d50c66a5fa68",
        horodatage: ISODate("2026-12-05T08:03:43Z"),
        login: "ubuntu",
        statut: "ECHEC",
        scoreIA: 0.6763
      },
      {
        logId: "f4a78730-b94c-4e93-86d5-317c35710bfe",
        horodatage: ISODate("2026-12-05T08:04:01Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6626
      },
      {
        logId: "d135d0b5-7ad8-4f38-8360-51b554a70e38",
        horodatage: ISODate("2026-12-05T08:04:13Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6892
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-05T08:51:13Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-05T10:00:13Z"),
        analysteId: ObjectId("6ae5a00016f4488157241955"),
        analysteLogin: "c.benkirane",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "5 événements corrélés, IP 198.51.100.150 (DE)."
      }
    ],
    dateCloture: null,
    cleDedup: "srv-test-01|198.51.100.150|2026-12-05",
    reglesDeclenchees: ["R01"],
    tags: ["DE", "ssh"]
  },
  {
    _id: ObjectId("6b14c818af07c7ed34bbbbb6"),
    titre: "Attaque sur compte privilégié depuis 198.51.100.33 sur srv-db-02",
    description: "7 échecs d'authentification en 1 min (SSH, port 22).",
    dateCreation: ISODate("2026-12-06T02:27:36Z"),
    severite: "CRITIQUE",
    statut: "EN_COURS",
    scoreRisque: NumberInt(96),
    ipSource: "198.51.100.33",
    serveurId: ObjectId("6a9bda104f1a8a1d93d20470"),
    serveurNom: "srv-db-02",
    regle: {
      regleId: ObjectId("6aa65800b2ad10b32ed4d802"),
      code: "R04",
      nom: "Attaque sur compte privilégié",
      type: "SEUIL_ECHECS"
    },
    analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
    nbEvenements: NumberInt(7),
    preuves: [
      {
        logId: "1ee4a0ff-2aa4-4b8d-8439-61ce6e31df0e",
        horodatage: ISODate("2026-12-06T02:24:00Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.6458
      },
      {
        logId: "13353e74-51dd-46af-9c45-7844417fd155",
        horodatage: ISODate("2026-12-06T02:24:06Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.631
      },
      {
        logId: "111f0235-6436-417e-a3a4-2d2425f6d209",
        horodatage: ISODate("2026-12-06T02:24:31Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.604
      },
      {
        logId: "e0fcb0d3-450c-4174-a8a5-9caa59547e55",
        horodatage: ISODate("2026-12-06T02:24:53Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.602
      },
      {
        logId: "2d7e34ce-7030-45aa-ba1e-04e2c78f98f3",
        horodatage: ISODate("2026-12-06T02:25:04Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.6398
      },
      {
        logId: "2bc82396-f85d-42e2-93fc-4fba90829d2f",
        horodatage: ISODate("2026-12-06T02:25:16Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.6234
      },
      {
        logId: "b6c6e54c-4b7e-4c00-bf13-23021711762c",
        horodatage: ISODate("2026-12-06T02:25:36Z"),
        login: "mysql",
        statut: "ECHEC",
        scoreIA: 0.658
      }
    ],
    suivis: [
      {
        date: ISODate("2026-12-06T02:34:36Z"),
        analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
        analysteLogin: "l.squalli",
        action: "PRISE_EN_CHARGE",
        ancienStatut: "NOUVELLE",
        nouveauStatut: "EN_COURS",
        commentaire: "Prise en charge, analyse des logs en cours."
      },
      {
        date: ISODate("2026-12-06T02:52:36Z"),
        analysteId: ObjectId("6abe130014aa4e719d3c7dec"),
        analysteLogin: "l.squalli",
        action: "COMMENTAIRE",
        ancienStatut: "EN_COURS",
        nouveauStatut: "EN_COURS",
        commentaire: "7 événements corrélés, IP 198.51.100.33 (CN)."
      }
    ],
    dateCloture: null,
    cleDedup: "srv-db-02|198.51.100.33|2026-12-06",
    reglesDeclenchees: ["R04"],
    tags: ["CN", "ssh"]
  },
  {
    _id: ObjectId("6b15cd3d8e9d4034990d2acf"),
    titre: "Force brute VPN depuis 198.51.100.201 sur srv-vpn-01",
    description: "7 échecs d'authentification en 15 min (OPENVPN, port 1194).",
    dateCreation: ISODate("2026-12-06T21:01:49Z"),
    severite: "HAUTE",
    statut: "NOUVELLE",
    scoreRisque: NumberInt(76),
    ipSource: "198.51.100.201",
    serveurId: ObjectId("6a9e7d105e6c9992b5fb12e0"),
    serveurNom: "srv-vpn-01",
    regle: {
      regleId: ObjectId("6aaf9280eb215136b4281e11"),
      code: "R11",
      nom: "Force brute VPN",
      type: "SEUIL_ECHECS"
    },
    analysteId: null,
    nbEvenements: NumberInt(7),
    preuves: [
      {
        logId: "b13e5ee0-88f3-463b-b22e-ebf259559745",
        horodatage: ISODate("2026-12-06T20:42:00Z"),
        login: "vpnuser",
        statut: "ECHEC",
        scoreIA: 0.6458
      },
      {
        logId: "7a834c7d-d5a8-437e-9ed4-bb5eb3bf683c",
        horodatage: ISODate("2026-12-06T20:44:50Z"),
        login: "vpnuser",
        statut: "ECHEC",
        scoreIA: 0.6323
      },
      {
        logId: "877258ec-1a98-46e4-850c-cf50182aad79",
        horodatage: ISODate("2026-12-06T20:48:01Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6032
      },
      {
        logId: "45e0e3a7-df9a-4262-93ee-d796298fa72e",
        horodatage: ISODate("2026-12-06T20:51:00Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.601
      },
      {
        logId: "61d8210b-226a-4ed3-8497-9df3e0a553e7",
        horodatage: ISODate("2026-12-06T20:54:03Z"),
        login: "vpnuser",
        statut: "ECHEC",
        scoreIA: 0.6091
      },
      {
        logId: "9f0d1bca-4165-40fd-b272-2886ad6d8bad",
        horodatage: ISODate("2026-12-06T20:55:41Z"),
        login: "i.tahiri",
        statut: "ECHEC",
        scoreIA: 0.6129
      },
      {
        logId: "7a061eaf-13b0-42dc-b118-84335ae93b39",
        horodatage: ISODate("2026-12-06T20:57:49Z"),
        login: "admin",
        statut: "ECHEC",
        scoreIA: 0.6144
      }
    ],
    suivis: [],
    dateCloture: null,
    cleDedup: "srv-vpn-01|198.51.100.201|2026-12-06",
    reglesDeclenchees: ["R11"],
    tags: ["IR", "openvpn"]
  },
  {
    _id: ObjectId("6b15f9a5719e3d1dd244cb53"),
    titre: "Force brute SSH depuis 203.0.113.160 sur srv-web-01",
    description: "8 échecs d'authentification en 2 min (SSH, port 22).",
    dateCreation: ISODate("2026-12-07T00:11:17Z"),
    severite: "HAUTE",
    statut: "NOUVELLE",
    scoreRisque: NumberInt(75),
    ipSource: "203.0.113.160",
    serveurId: ObjectId("6a97e59024114258751b4c83"),
    serveurNom: "srv-web-01",
    regle: {
      regleId: ObjectId("6aa263801f4f5dd7b0e8b84c"),
      code: "R01",
      nom: "Force brute SSH",
      type: "SEUIL_ECHECS"
    },
    analysteId: null,
    nbEvenements: NumberInt(8),
    preuves: [
      {
        logId: "fbf27f82-e674-4637-ae14-02a1a1664fae",
        horodatage: ISODate("2026-12-07T00:08:00Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.5694
      },
      {
        logId: "42bdfe97-862b-484b-bd5a-6141d785eb7e",
        horodatage: ISODate("2026-12-07T00:08:19Z"),
        login: "root",
        statut: "ECHEC",
        scoreIA: 0.546
      },
      {
        logId: "8aa707b7-4f70-47f8-ae75-15208a07f8f0",
        horodatage: ISODate("2026-12-07T00:08:42Z"),
        login: "postgres",
        statut: "ECHEC",
        scoreIA: 0.5438
      },
      {
        logId: "b2b5c518-a3a7-4026-9b40-2888495516b4",
        horodatage: ISODate("2026-12-07T00:09:08Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.6109
      },
      {
        logId: "9de0f3d4-2539-48d1-8356-89fbb0b2c8ea",
        horodatage: ISODate("2026-12-07T00:09:41Z"),
        login: "guest",
        statut: "ECHEC",
        scoreIA: 0.5572
      },
      {
        logId: "96d6c95a-55b3-4766-bc29-a4e476419348",
        horodatage: ISODate("2026-12-07T00:09:54Z"),
        login: "guest",
        statut: "ECHEC",
        scoreIA: 0.6005
      },
      {
        logId: "e2f72735-00f1-4607-8113-a5458a8ad881",
        horodatage: ISODate("2026-12-07T00:10:02Z"),
        login: "ftpuser",
        statut: "ECHEC",
        scoreIA: 0.607
      },
      {
        logId: "9c0102e7-1c5f-4a34-a649-2aabfcfeddf9",
        horodatage: ISODate("2026-12-07T00:10:17Z"),
        login: "oracle",
        statut: "ECHEC",
        scoreIA: 0.6077
      }
    ],
    suivis: [],
    dateCloture: null,
    cleDedup: "srv-web-01|203.0.113.160|2026-12-07",
    reglesDeclenchees: ["R01"],
    tags: ["BR", "ssh"]
  },
  {
    _id: ObjectId("6b1648b0523a79ca2ed1e2dd"),
    titre: "Force brute RDP depuis 192.0.2.99 sur srv-rh-01",
    description: "8 échecs d'authentification en 2 min (RDP, port 3389) suivis d'une connexion RÉUSSIE.",
    dateCreation: ISODate("2026-12-07T05:48:32Z"),
    severite: "CRITIQUE",
    statut: "NOUVELLE",
    scoreRisque: NumberInt(100),
    ipSource: "192.0.2.99",
    serveurId: ObjectId("6aa666106ce9da661dcf884c"),
    serveurNom: "srv-rh-01",
    regle: {
      regleId: ObjectId("6aa3b5007615cff4981199df"),
      code: "R02",
      nom: "Force brute RDP",
      type: "SEUIL_ECHECS"
    },
    analysteId: null,
    nbEvenements: NumberInt(9),
    preuves: [
      {
        logId: "a84093c1-ce43-45f3-905f-0ddfe7c6a33b",
        horodatage: ISODate("2026-12-07T05:44:00Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6162
      },
      {
        logId: "2537e0dc-d238-4556-9b82-8f115f7b3cc5",
        horodatage: ISODate("2026-12-07T05:44:06Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.5535
      },
      {
        logId: "e214f6a1-fa7f-44af-b2d2-69528b62c905",
        horodatage: ISODate("2026-12-07T05:44:22Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.5455
      },
      {
        logId: "398333c4-9c97-403d-9716-aa7b72ef1c9b",
        horodatage: ISODate("2026-12-07T05:44:39Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.5402
      },
      {
        logId: "80c9c2e5-9128-4efd-8f20-03dcdf6bb149",
        horodatage: ISODate("2026-12-07T05:45:12Z"),
        login: "rh_admin",
        statut: "ECHEC",
        scoreIA: 0.5512
      },
      {
        logId: "dc0d279f-3731-4047-9d43-a016491c9565",
        horodatage: ISODate("2026-12-07T05:45:44Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.5543
      },
      {
        logId: "a699ccbc-b2ec-4dee-bde8-88c5bdbd20da",
        horodatage: ISODate("2026-12-07T05:45:58Z"),
        login: "k.ziani",
        statut: "ECHEC",
        scoreIA: 0.6098
      },
      {
        logId: "26902755-2e5b-41b2-b62a-65b23d5c4e98",
        horodatage: ISODate("2026-12-07T05:46:21Z"),
        login: "administrator",
        statut: "ECHEC",
        scoreIA: 0.5616
      },
      {
        logId: "cd9443f0-e232-4466-b6f2-1f24127c88fd",
        horodatage: ISODate("2026-12-07T05:46:32Z"),
        login: "admin",
        statut: "SUCCES",
        scoreIA: 0.6596
      }
    ],
    suivis: [],
    dateCloture: null,
    cleDedup: "srv-rh-01|192.0.2.99|2026-12-07",
    reglesDeclenchees: ["R02"],
    tags: ["PK", "compromission", "rdp"]
  }
]);

// journal_acces : 269 documents
db.journal_acces.insertMany([
  {
    _id: ObjectId("6b04f2433d09295be6aff1be"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T02:11:15Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°1 : prise en charge"
  },
  {
    _id: ObjectId("6b04f7a76ab475ce2a758006"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T02:34:15Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°1 : commentaire"
  },
  {
    _id: ObjectId("6b0539ec802417793a432310"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-24T07:17:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053a64a83208276a6a3672"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-24T07:19:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053b189a254ef2a01d36da"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-24T07:22:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053c8083d7709369b1b408"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:28:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053cf88b5ed4e4c2465ea7"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:30:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053d345c0750558c790473"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:31:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.27",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b053d70ea3724be4f7383e3"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:32:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053dac174be20f87a99861"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:33:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053de8886d467c5126cf38"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:34:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053e9c75a5b5360bc6edbe"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:37:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053e9c23148e1edd5f9ccc"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:37:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053e9c3f28d7da492b1dd3"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-24T07:37:00Z"),
    action: "CONSULTATION",
    ressource: "/api/journal-acces",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053f145ac4bce79057c1fd"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:39:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b053fc8ba39a9dc3d17a753"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T07:42:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b054fc70a12e98839c46793"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T08:50:15Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°34 : prise en charge"
  },
  {
    _id: ObjectId("6b055567ea7f37bec3bec019"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T09:14:15Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°1 : cloture"
  },
  {
    _id: ObjectId("6b0562622439f29e5218a739"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T10:09:38Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°32 : prise en charge"
  },
  {
    _id: ObjectId("6b056be78de173452d75e2c3"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T10:50:15Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°34 : cloture"
  },
  {
    _id: ObjectId("6b057e82ed502b264bfc104e"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T12:09:38Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°32 : cloture"
  },
  {
    _id: ObjectId("6b058f2b1a66e43b0b9e1a58"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T13:20:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°2 : prise en charge"
  },
  {
    _id: ObjectId("6b0590e0e060868dcb869c77"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T13:28:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0591d09677322c60a834f7"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T13:32:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b059924c9c259d136cec14c"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T14:03:16Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°33 : prise en charge"
  },
  {
    _id: ObjectId("6b059b5b15e86162182abc20"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T14:12:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°2 : commentaire"
  },
  {
    _id: ObjectId("6b05b5444c8f83c8cdd3c011"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T16:03:16Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°33 : cloture"
  },
  {
    _id: ObjectId("6b05b87c9b4e7ba9994a16c9"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-24T16:17:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b05bd2c324492003f140288"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T16:37:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b05c3ef4ac5c47b606e0688"),
    utilisateurId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T17:05:51Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.16",
    resultat: "SUCCES",
    details: "Alerte n°35 : prise en charge"
  },
  {
    _id: ObjectId("6b05e00f12379cb38792f4f2"),
    utilisateurId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T19:05:51Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.16",
    resultat: "SUCCES",
    details: "Alerte n°35 : cloture"
  },
  {
    _id: ObjectId("6b05ec37b9a7f5c6da044d4e"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-24T19:57:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°2 : cloture"
  },
  {
    _id: ObjectId("6b068a40dc8958da82aa1315"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-25T07:12:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068ab8675c16f9ed71dab9"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-25T07:14:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068af49e2b10b0b679b145"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:15:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068b6c2989a78e103ce58c"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:17:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068b6ce9c0d93281b0f30f"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-25T07:17:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068c20f0b9d4955862f2e1"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:20:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b068f68d4f8f2878ef4e1f3"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:34:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b068fa48e6cdc66a90d32ce"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:35:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b06901c113074530e4bf4f0"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:37:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0690d0e129dc46b1b8effd"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:40:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0691483342f189ac2f6c50"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:42:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0691c0ac2ceda96d7ae588"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:44:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b069274732af834d47681fd"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T07:47:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b06afa557ee8a04db04d5c4"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T09:51:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°3 : prise en charge"
  },
  {
    _id: ObjectId("6b06bae515c9404529e67a60"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T10:39:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°3 : commentaire"
  },
  {
    _id: ObjectId("6b06e5a88ca7be332614a765"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T13:42:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b06ecb0efeacf1416bc60b1"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-25T14:12:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b070984501c8363c7529992"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T16:15:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b070e3403d5c4cfa6ef742c"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T16:35:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b073141325102419e2e10f8"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T19:04:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°3 : cloture"
  },
  {
    _id: ObjectId("6b07622787deca5c34de850a"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T22:33:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: "Alerte n°4 : prise en charge"
  },
  {
    _id: ObjectId("6b0770af0a235d209c5f72c6"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-25T23:35:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: "Alerte n°4 : commentaire"
  },
  {
    _id: ObjectId("6b07880ef7d411d1806cdf85"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T01:14:54Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°5 : prise en charge"
  },
  {
    _id: ObjectId("6b0794f8669782970a8d2974"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T02:10:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°6 : prise en charge"
  },
  {
    _id: ObjectId("6b079b93570d88309bd1b9ad"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T02:38:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: "Alerte n°4 : cloture"
  },
  {
    _id: ObjectId("6b07a42e4eed885ba2133cb2"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T03:14:54Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°5 : commentaire"
  },
  {
    _id: ObjectId("6b07a86ca5c6e2cc9cc18020"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T03:33:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°6 : commentaire"
  },
  {
    _id: ObjectId("6b07bba44c15ce2e9162c067"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T04:55:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°6 : cloture"
  },
  {
    _id: ObjectId("6b07d96815db52c101a5c4d6"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-11-26T07:02:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07d9e02f8f1b017804ae01"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-11-26T07:04:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07da94583bcbb604cf89e5"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-11-26T07:07:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07dd2819ae4ec6f82da07d"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:18:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07dd28ba852b702112bdb0"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:18:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07dda078a367ef0681d0a3"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:20:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07dda0ad6760bc01ba0f4c"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:20:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07de187c15b2b8edca6b92"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-11-26T07:22:00Z"),
    action: "CONSULTATION",
    ressource: "/api/journal-acces",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07de54b7cf66b346eb607a"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:23:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07de548fc8c6221cc8b96a"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:23:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07df44b6815c6b79b4754a"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:27:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07dfbcc8a68aa105429a8d"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:29:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b07e070be792d399f0b71c3"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T07:32:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0814aecc6840f209b6ad18"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T11:14:54Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°5 : cloture"
  },
  {
    _id: ObjectId("6b08318892e72f06e8a6343e"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T13:18:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b083bd8b85be79fac4da592"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-11-26T14:02:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b083f9827e9a58a0047386b"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T14:18:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b085dd45df89b3d0684fdd9"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-26T16:27:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0908dd62c53171a7548572"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T04:36:45Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°7 : prise en charge"
  },
  {
    _id: ObjectId("6b090e41415d4775747b5949"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T04:59:45Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°7 : commentaire"
  },
  {
    _id: ObjectId("6b092e30ae2b0682a8a31f6b"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:16:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b092ea8741d7d0baf7d7457"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:18:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b092f5c3b6ce19055ce5b08"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:21:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0931783637fcd4a632230b"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-27T07:30:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0931f05126c04932e64b33"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-27T07:32:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0932a4962de582e06b6c46"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-27T07:35:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0933d07e9422e6ede1bb5d"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:40:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b093448ff674413db1952a3"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:42:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0934fc549c116bc283b9d8"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:45:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0935b00bd55c166eace0a9"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:48:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0936285c90027eac8ecab7"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:50:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0936dc622199497fc21a24"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T07:53:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b095a315b15c7b37e5030b3"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T10:23:45Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°7 : cloture"
  },
  {
    _id: ObjectId("6b095bc3f38cda61b30bec27"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T10:30:27Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°8 : prise en charge"
  },
  {
    _id: ObjectId("6b096afff46d86089b0d18e1"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T11:35:27Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°8 : commentaire"
  },
  {
    _id: ObjectId("6b0990a0514b82f41e82d5cf"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T14:16:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0993e8d8dfe9e4a990d329"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-11-27T14:30:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b099640fa177f6fd68c1b93"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T14:40:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b099d63bde4189549bdbefa"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T15:10:27Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°8 : cloture"
  },
  {
    _id: ObjectId("6b09b440df9a9fa997d03110"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-27T16:48:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0ab4ab2187b27469010151"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T11:02:03Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°9 : prise en charge"
  },
  {
    _id: ObjectId("6b0ab759558fca930af93ace"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T11:13:29Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°31 : prise en charge"
  },
  {
    _id: ObjectId("6b0acd0bbbd5928170dcf53b"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T12:46:03Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°9 : commentaire"
  },
  {
    _id: ObjectId("6b0ad379e6b280d8001ea530"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T13:13:29Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°31 : cloture"
  },
  {
    _id: ObjectId("6b0b08325286d183d15694bb"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T16:58:26Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°36 : prise en charge"
  },
  {
    _id: ObjectId("6b0b2452a0103fd2bd5ce61b"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T18:58:26Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°36 : cloture"
  },
  {
    _id: ObjectId("6b0b3647daa951ecd310d266"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-28T20:15:03Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°9 : cloture"
  },
  {
    _id: ObjectId("6b0b6dfbcb25e231b7fc701e"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T00:12:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°10 : prise en charge"
  },
  {
    _id: ObjectId("6b0b76a784135e1c3475420f"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T00:49:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°10 : commentaire"
  },
  {
    _id: ObjectId("6b0b8634fe3f45749c8d34e7"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T01:56:04Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: "Alerte n°11 : prise en charge"
  },
  {
    _id: ObjectId("6b0b93cce65a93f322273407"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T02:54:04Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: "Alerte n°11 : commentaire"
  },
  {
    _id: ObjectId("6b0bddc75e68ce6bbf92c064"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T08:09:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°10 : cloture"
  },
  {
    _id: ObjectId("6b0be25057046e1473e601d8"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T08:29:04Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: "Alerte n°11 : cloture"
  },
  {
    _id: ObjectId("6b0cb014adeffb5813e3c774"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T23:07:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: "Alerte n°12 : prise en charge"
  },
  {
    _id: ObjectId("6b0cb8c0d2cc2b00f38bf9db"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-29T23:44:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: "Alerte n°12 : commentaire"
  },
  {
    _id: ObjectId("6b0cc388eed2b3e162c24a00"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T00:30:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: "Alerte n°12 : cloture"
  },
  {
    _id: ObjectId("6b0cfb74457b7051f318cab6"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T04:28:36Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: "Alerte n°14 : prise en charge"
  },
  {
    _id: ObjectId("6b0d12a8a52d6df3532498e4"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T06:07:36Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: "Alerte n°14 : commentaire"
  },
  {
    _id: ObjectId("6b0d17581cf70547629d714e"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T06:27:36Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: "Alerte n°14 : cloture"
  },
  {
    _id: ObjectId("6b0d1f6831eeae73f5600ec7"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:02:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d1fe08b834bf494709fea"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:04:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d1fe0e5b1a333ea5b748b"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:04:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d20581e61de5ac7820d2b"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:06:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d20942c52f4fb79d7c84e"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:07:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d210c97d761bad95262ac"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:09:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d245437ee5fe7a8c41a78"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-30T07:23:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d24ccd4fd4cb7ded48b73"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-30T07:25:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d2580e29bb663ea3817e2"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-30T07:28:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d26e8070bcb7d46b29a55"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:34:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d2760894c2d309c35c460"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:36:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d281498fe1d2fc721f45e"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T07:39:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d29045b53d784de0923bc"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-30T07:43:00Z"),
    action: "CONSULTATION",
    ressource: "/api/journal-acces",
    methode: "GET",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d5a00c6654952c3c60b2c"),
    utilisateurId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T11:12:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.16",
    resultat: "SUCCES",
    details: "Alerte n°15 : prise en charge"
  },
  {
    _id: ObjectId("6b0d65b8d262ce131b99a6d5"),
    utilisateurId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T12:02:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.16",
    resultat: "SUCCES",
    details: "Alerte n°15 : commentaire"
  },
  {
    _id: ObjectId("6b0d73c84121af5df682bdac"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T13:02:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d78b4604b2d67cbe59ab0"),
    utilisateurId: ObjectId("6a9a7a808306d03bf38b2ffc"),
    login: "k.benjelloun",
    role: "ADMIN",
    horodatage: ISODate("2026-11-30T13:23:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.11",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d82506428fa8f3f57ea54"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T14:04:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0d8e9cdf02f9fef203c9ae"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T14:56:28Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: "Alerte n°13 : prise en charge"
  },
  {
    _id: ObjectId("6b0d916c3b2b1eb5a6181091"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T15:08:28Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: "Alerte n°13 : commentaire"
  },
  {
    _id: ObjectId("6b0da578be4cd952828acc2b"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T16:34:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0db638fb3d9989704a0712"),
    utilisateurId: ObjectId("6ab62a00c5e818fac0433cbd"),
    login: "h.ouazzani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T17:45:28Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.18",
    resultat: "SUCCES",
    details: "Alerte n°13 : cloture"
  },
  {
    _id: ObjectId("6b0dbd601c084f44e19f3a74"),
    utilisateurId: ObjectId("6aae4100d7a7a3cc8c3d5f16"),
    login: "i.fassi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-11-30T18:16:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.16",
    resultat: "SUCCES",
    details: "Alerte n°15 : cloture"
  },
  {
    _id: ObjectId("6b0e316bdb84b2720e72b830"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T02:31:07Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: "Alerte n°16 : prise en charge"
  },
  {
    _id: ObjectId("6b0e3e4faf65ff4097e9b4e5"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T03:26:07Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: "Alerte n°16 : commentaire"
  },
  {
    _id: ObjectId("6b0e70709c9bc5047fdd8202"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:00:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e70e860c02f99a1410fe6"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:02:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e719c3dcc40f1cad82b5b"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:05:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e71d8d5e1ae608584ceef"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:06:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b0e72145cb37f811432b9b9"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:07:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e728ccd4f6a0eb4ff6028"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:09:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7340f6dc31c3defadae8"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:12:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e78a49df274af945af439"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:35:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.24",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b0e78e0ab0ca019ecd94c29"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:36:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e795874b07b6e4cb82ad8"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:38:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7a0c00ff3d6fe01d0660"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T07:41:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7afc5ee25397c60bcf98"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T07:45:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.13",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b0e7b3824ba2adda413c35a"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T07:46:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7bb066f0a633db85fbfd"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T07:48:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7c649d20ddebd58d75d6"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T07:51:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0e7fe86190cc64b6e5681c"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T08:06:00Z"),
    action: "CONSULTATION",
    ressource: "/api/journal-acces",
    methode: "GET",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0ea443f726e0fc98c0fd49"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T10:41:07Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: "Alerte n°16 : cloture"
  },
  {
    _id: ObjectId("6b0ebb5720ea63e9b54bb664"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T12:19:35Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°17 : prise en charge"
  },
  {
    _id: ObjectId("6b0ec674d6afee1b62c5da88"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T13:07:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0ec6974e81a384dadfdc7b"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T13:07:35Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°17 : commentaire"
  },
  {
    _id: ObjectId("6b0ed2e0974ed2945e7ceca2"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T14:00:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0ede7f47f06cd8308822ed"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T14:49:35Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: "Alerte n°17 : cloture"
  },
  {
    _id: ObjectId("6b0eebb86fa8aca3f2ee0ce1"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-01T15:46:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0ef77024984e6fcfd81b8c"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-01T16:36:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0f826c602590c5cf76541b"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T02:29:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°19 : prise en charge"
  },
  {
    _id: ObjectId("6b0f93886f6d2112b70b644d"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T03:42:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°19 : commentaire"
  },
  {
    _id: ObjectId("6b0fa954963d3f313fbaf5eb"),
    utilisateurId: ObjectId("6addb700bef7e268ffe976ab"),
    login: "s.naciri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T05:15:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.28",
    resultat: "SUCCES",
    details: "Alerte n°19 : cloture"
  },
  {
    _id: ObjectId("6b0fb270272629ffc345449b"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T05:53:52Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°18 : prise en charge"
  },
  {
    _id: ObjectId("6b0fba686c4931f4b3623c95"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T06:27:52Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°18 : commentaire"
  },
  {
    _id: ObjectId("6b0fc1f0362a2e9df7f340da"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-02T07:00:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc2688ed71dcda8a08b17"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-02T07:02:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc31c7026bd2a83ae04ae"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-02T07:05:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc5ec7e004ec4f96064aa"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:17:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc664d244f7e49ae39989"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:19:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc6a0bdbc3becd4b669b9"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-02T07:20:00Z"),
    action: "CONSULTATION",
    ressource: "/api/journal-acces",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc7180c182b82f135bf20"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:22:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc754f959997cffe9924a"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:23:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc7cc78b4421efa9756a4"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:25:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc880723f7e402c2d2ea3"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:28:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc934fc70b9af60c36d39"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:31:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fc9ac6de38fd2e5859989"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:33:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fca6035a10ea6a06c3736"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T07:36:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b0fe1941bb921066407fc22"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T09:15:00Z"),
    action: "ACCES_REFUSE",
    ressource: "/api/utilisateurs",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "REFUSE",
    details: "Rôle ANALYSTE insuffisant (ADMIN requis)"
  },
  {
    _id: ObjectId("6b10182844a822362986def4"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T13:07:52Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: "Alerte n°18 : cloture"
  },
  {
    _id: ObjectId("6b101a4c9c75ecb903aae402"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T13:17:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b101bb4b00e81362e7fb204"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T13:23:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b101d94a443d89261faac40"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T13:31:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b103270c87fdf047fe97d32"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-02T15:00:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b10851b24f3536134bc779b"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T20:52:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: "Alerte n°20 : prise en charge"
  },
  {
    _id: ObjectId("6b10949302348a1ff82c6d27"),
    utilisateurId: ObjectId("6aba1e803d6c51e370eb9a0a"),
    login: "r.kettani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-02T21:58:43Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.19",
    resultat: "SUCCES",
    details: "Alerte n°20 : commentaire"
  },
  {
    _id: ObjectId("6b10d77b7a33fd4979c8d7c0"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T02:44:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°21 : prise en charge"
  },
  {
    _id: ObjectId("6b10e6b75c3a150834758da7"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T03:49:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°21 : commentaire"
  },
  {
    _id: ObjectId("6b10f017f7f87295e39d18e0"),
    utilisateurId: ObjectId("6ad5ce00ffb88309fadb8908"),
    login: "f.zahraoui",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T04:29:11Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.26",
    resultat: "SUCCES",
    details: "Alerte n°21 : cloture"
  },
  {
    _id: ObjectId("6b1117e449796fc5c83380e0"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:19:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b11185c2a985776c5625448"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:21:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1118d4de7e278e345086d2"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-03T07:23:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b11191002e3be12635cec83"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:24:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b11194c5f0876c3735cc9d4"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-03T07:25:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111a00b4af8c35395d5dd9"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-03T07:28:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111ba4d4d4715f58b8f631"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:35:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111c1c8bfcf3c5abcbab74"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:37:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111cd010e21e6194ad61e4"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:40:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111f2856ed390d541a94c9"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:50:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b111fa0131aa8bfeaafdc65"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:52:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b112054d0392de9439a3d7d"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T07:55:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b116c444d3e18d6c8ece81b"),
    utilisateurId: ObjectId("6ac9f080af67d461e4163207"),
    login: "t.lahlou",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T13:19:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.23",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b11700467ce7e8e75a52d16"),
    utilisateurId: ObjectId("6aa658009f19950499dd251d"),
    login: "analyste",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T13:35:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.14",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1173882361e30697295ae8"),
    utilisateurId: ObjectId("6ad9c280ce1d62e05b4c8012"),
    login: "b.mansouri",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T13:50:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.27",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b117b44fd980577a795c218"),
    utilisateurId: ObjectId("6a96860051c9bc701e7ea419"),
    login: "admin",
    role: "ADMIN",
    horodatage: ISODate("2026-12-03T14:23:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.10",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b118d71f0fe3259caed8414"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T15:40:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°22 : prise en charge"
  },
  {
    _id: ObjectId("6b1196d1b2d48cc5de6c8acb"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T16:20:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°22 : commentaire"
  },
  {
    _id: ObjectId("6b11df79427fdca3ed6ed788"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-03T21:30:33Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: "Alerte n°22 : cloture"
  },
  {
    _id: ObjectId("6b1213f7c1f940cbf97893e0"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T01:14:31Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°23 : prise en charge"
  },
  {
    _id: ObjectId("6b122207d5ace14dbfebad5d"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T02:14:31Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°23 : commentaire"
  },
  {
    _id: ObjectId("6b1268ec4b6f5291903c35b1"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:17:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b1268ece9225cf287a62430"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:17:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b12692840c8d9fd8b8b4e64"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:18:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126964cd7e976869e5d4fb"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:19:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1269a016fbe9a6d0b47d33"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:20:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126a18c057e7915442b8d0"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:22:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126a549ffa4677553c84f0"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:23:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126a901e6d9c47108d4770"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:24:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126b0836c771c5264b8659"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:26:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126bbcd509d0392d8b73ed"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T07:29:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126f7cc8685639d4672cdb"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-12-04T07:45:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b126ff42a38b717e9bf0dba"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-12-04T07:47:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1270a87782f056597bd36e"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-12-04T07:50:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b12ac8b54a4821304f1b8cd"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T12:05:31Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: "Alerte n°23 : cloture"
  },
  {
    _id: ObjectId("6b12b9c83ce09dcf9de9f4fe"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T13:02:00Z"),
    action: "ACCES_REFUSE",
    ressource: "/api/regles",
    methode: "POST",
    adresseIP: "10.40.0.20",
    resultat: "REFUSE",
    details: "Rôle ANALYSTE insuffisant (ADMIN requis)"
  },
  {
    _id: ObjectId("6b12cb5cab71d403dae2919a"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T14:17:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b12cb9875d796266178764e"),
    utilisateurId: ObjectId("6ac20780d11745ad49889310"),
    login: "y.amrani",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T14:18:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.21",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b12d1ec86d3e9bddc254c83"),
    utilisateurId: ObjectId("6a9e6f00f3f49249dc28ff90"),
    login: "s.alami",
    role: "ADMIN",
    horodatage: ISODate("2026-12-04T14:45:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.12",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b12e308aabe94cb1a8a430f"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T15:58:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°24 : prise en charge"
  },
  {
    _id: ObjectId("6b12e6c86bbf6dbd87490370"),
    utilisateurId: ObjectId("6aaa4c80c88b28756bad6be2"),
    login: "o.chraibi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T16:14:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.15",
    resultat: "SUCCES",
    details: "Alerte n°24 : commentaire"
  },
  {
    _id: ObjectId("6b12e920923f18e1a332fc70"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-04T16:24:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b13925823cc69bb0f3c7e22"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T04:26:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°25 : prise en charge"
  },
  {
    _id: ObjectId("6b13a42882c9d98d9a1e105a"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T05:42:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°25 : commentaire"
  },
  {
    _id: ObjectId("6b13b1c0cf665ca7232ae3d6"),
    utilisateurId: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T06:40:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.29",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b13b1fc17ec63c45d894d82"),
    utilisateurId: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T06:41:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.29",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b13b238b2ed4f6d9bb74ff1"),
    utilisateurId: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T06:42:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.29",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b13b2741a6b201a902f9310"),
    utilisateurId: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T06:43:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.29",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b13b2b00a4ee30c411a6d91"),
    utilisateurId: ObjectId("6ae1ab801389b372a341738c"),
    login: "w.raji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T06:44:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.29",
    resultat: "ECHEC",
    details: "Mot de passe incorrect - compte verrouillé"
  },
  {
    _id: ObjectId("6b13d081a54274a3f23a6eca"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T08:51:13Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°26 : prise en charge"
  },
  {
    _id: ObjectId("6b13e0ad1df5db69d6af61a1"),
    utilisateurId: ObjectId("6ae5a00016f4488157241955"),
    login: "c.benkirane",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T10:00:13Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.30",
    resultat: "SUCCES",
    details: "Alerte n°26 : commentaire"
  },
  {
    _id: ObjectId("6b140530d7822a84b57fb8f5"),
    utilisateurId: ObjectId("6ac5fc0002f0ee99731c9452"),
    login: "z.sebti",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-05T12:36:00Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.22",
    resultat: "SUCCES",
    details: "Alerte n°25 : cloture"
  },
  {
    _id: ObjectId("6b14c9bc16038b435ed59bfd"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-06T02:34:36Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: "Alerte n°27 : prise en charge"
  },
  {
    _id: ObjectId("6b14cdf466e1f53fc4897f46"),
    utilisateurId: ObjectId("6abe130014aa4e719d3c7dec"),
    login: "l.squalli",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-06T02:52:36Z"),
    action: "MODIFICATION",
    ressource: "/api/alertes",
    methode: "PATCH",
    adresseIP: "10.40.0.20",
    resultat: "SUCCES",
    details: "Alerte n°27 : commentaire"
  },
  {
    _id: ObjectId("6b15ddb039168064472e747f"),
    utilisateurId: null,
    login: "inconnu",
    role: null,
    horodatage: ISODate("2026-12-06T22:12:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.30.9.66",
    resultat: "ECHEC",
    details: "Login inexistant : 'admin' OR 1=1 (tentative d'injection rejetée)"
  },
  {
    _id: ObjectId("6b165a60158733e5aa05fd23"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:04:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b165ad8c1b21f8e20d00a9d"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:06:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b165b14f9863d15856b64c5"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:07:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b165b8caccf5b56e2f1e0c7"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:09:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b165b8c5ccc4bca7b3fbe86"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:09:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b165c40dd660b4247b43c41"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:12:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1662945816bea2ee12a84c"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-07T07:39:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b16630c786ab9714ac27c06"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:41:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "ECHEC",
    details: "Mot de passe incorrect"
  },
  {
    _id: ObjectId("6b16630c91774fe2b5f4d72d"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-07T07:41:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b166348aa1d968be3f150ab"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:42:00Z"),
    action: "CONNEXION",
    ressource: "/api/auth/login",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1663c0a251153f4004ec07"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:44:00Z"),
    action: "CONSULTATION",
    ressource: "/api/tableau-de-bord",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b1663c0a7b27cf1e61d9f72"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-07T07:44:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b166474ab4512efad32626d"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T07:47:00Z"),
    action: "CONSULTATION",
    ressource: "/api/alertes",
    methode: "GET",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b16b6f4776b4e47e1bfe3d6"),
    utilisateurId: ObjectId("6aa2638039292d22e255accb"),
    login: "m.tazi",
    role: "ADMIN",
    horodatage: ISODate("2026-12-07T13:39:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.13",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b16cae07821d9b9d479f086"),
    utilisateurId: ObjectId("6acde5005071950eadec6f11"),
    login: "g.bouzidi",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T15:04:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.24",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b16d3c8efaf5842c58ebc76"),
    utilisateurId: ObjectId("6ab23580c4a334bfc6cd75e9"),
    login: "a.berrada",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T15:42:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.17",
    resultat: "SUCCES",
    details: null
  },
  {
    _id: ObjectId("6b16d9a47dce15b55008a71e"),
    utilisateurId: ObjectId("6ad1d980406329bc65b00a2d"),
    login: "n.hajji",
    role: "ANALYSTE",
    horodatage: ISODate("2026-12-07T16:07:00Z"),
    action: "DECONNEXION",
    ressource: "/api/auth/logout",
    methode: "POST",
    adresseIP: "10.40.0.25",
    resultat: "SUCCES",
    details: null
  }
]);

print("\nNombre de documents par collection :");
db.getCollectionNames().sort().forEach(c => print("  " + c.padEnd(18) + db[c].countDocuments()));
