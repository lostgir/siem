/* Mini SIEM - interface web (JavaScript sans framework).
 * Sécurité côté client :
 *  - le jeton JWT est gardé en sessionStorage (effacé à la fermeture de l'onglet) ;
 *  - toute donnée affichée passe par esc() : les logs contiennent des valeurs fournies
 *    par des attaquants (login, user-agent…) qui ne doivent jamais être interprétées en HTML ;
 *  - aucun script ni gestionnaire inline (compatible avec la Content-Security-Policy). */
"use strict";

const etat = { jeton: sessionStorage.getItem("jeton"), utilisateur: JSON.parse(sessionStorage.getItem("utilisateur") || "null") };
const $ = (sel, racine = document) => racine.querySelector(sel);
const contenu = $("#contenu");

// ------------------------------------------------------------------ utilitaires
function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const fmtDate = d => d ? new Date(d).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }) : "—";
const fmtHeure = d => d ? new Date(d).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }) : "—";
const LIB_STATUT = { NOUVELLE: "Nouvelle", EN_COURS: "En cours", RESOLUE: "Résolue", FAUX_POSITIF: "Faux positif", ECHEC: "Échec", SUCCES: "Succès" };
const badgeSev = s => `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
const badgeSt = s => `<span class="badge st-${esc(s)}">${esc(LIB_STATUT[s] || s)}</span>`;
const estAdmin = () => etat.utilisateur && etat.utilisateur.role === "ADMIN";
const aujourdHui = () => new Date().toISOString().slice(0, 10);

function notifier(msg, erreur = false) {
  const n = $("#notification");
  n.textContent = msg;
  n.classList.toggle("erreur-notif", erreur);
  n.classList.remove("masque");
  clearTimeout(notifier.t);
  notifier.t = setTimeout(() => n.classList.add("masque"), 4000);
}

async function api(chemin, options = {}) {
  const rep = await fetch(chemin, {
    ...options,
    headers: { "Content-Type": "application/json", ...(etat.jeton ? { Authorization: "Bearer " + etat.jeton } : {}) },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (rep.status === 401 && chemin !== "/api/auth/connexion") { deconnecter(false); throw new Error("Session expirée"); }
  const donnees = await rep.json().catch(() => ({}));
  if (!rep.ok) {
    const d = donnees.detail;
    throw new Error(Array.isArray(d) ? d.map(e => `${e.loc.slice(-1)[0]} : ${e.msg}`).join(" ; ") : (d || "Erreur " + rep.status));
  }
  return donnees;
}

// ------------------------------------------------------------------ connexion
$("#form-connexion").addEventListener("submit", async e => {
  e.preventDefault();
  const f = new FormData(e.target);
  $("#erreur-connexion").textContent = "";
  try {
    const r = await api("/api/auth/connexion", { method: "POST", body: { login: f.get("login"), motDePasse: f.get("motDePasse") } });
    etat.jeton = r.jeton; etat.utilisateur = r.utilisateur;
    sessionStorage.setItem("jeton", r.jeton);
    sessionStorage.setItem("utilisateur", JSON.stringify(r.utilisateur));
    e.target.reset();
    demarrer();
  } catch (err) { $("#erreur-connexion").textContent = err.message; }
});

async function deconnecter(prevenirServeur = true) {
  if (prevenirServeur && etat.jeton) { try { await api("/api/auth/deconnexion", { method: "POST" }); } catch (_) { /* déjà expiré */ } }
  etat.jeton = null; etat.utilisateur = null;
  sessionStorage.clear();
  $("#application").classList.add("masque");
  $("#ecran-connexion").classList.remove("masque");
}
$("#btn-deconnexion").addEventListener("click", () => deconnecter());

function demarrer() {
  $("#ecran-connexion").classList.add("masque");
  $("#application").classList.remove("masque");
  const u = etat.utilisateur;
  $("#profil-nom").textContent = `${u.prenom} ${u.nom}`;
  $("#profil-role").textContent = u.role;
  document.querySelectorAll(".admin-seul").forEach(a => a.classList.toggle("masque", !estAdmin()));
  router();
}

// ------------------------------------------------------------------ routage
const PAGES = { "tableau-de-bord": pageTableauDeBord, alertes: pageAlertes, logs: pageLogs, ips: pageIps,
                serveurs: pageServeurs, regles: pageRegles, ia: pageIA, utilisateurs: pageUtilisateurs, journal: pageJournal };
async function router() {
  if (!etat.jeton) return;
  const nom = (location.hash.slice(1).split("?")[0]) || "tableau-de-bord";
  document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("actif", a.dataset.page === nom));
  contenu.innerHTML = '<p class="vide">Chargement…</p>';
  try { await (PAGES[nom] || pageTableauDeBord)(); }
  catch (err) { contenu.innerHTML = `<div class="carte erreur">${esc(err.message)}</div>`; }
}
window.addEventListener("hashchange", router);

// ------------------------------------------------------------------ infobulles des graphiques
const bulle = $("#infobulle");
document.addEventListener("mousemove", e => {
  const cible = e.target.closest("[data-bulle]");
  if (!cible) { bulle.classList.add("masque"); return; }
  bulle.innerHTML = cible.dataset.bulle;   // contenu déjà échappé à la construction
  bulle.classList.remove("masque");
  bulle.style.left = Math.min(e.clientX + 12, innerWidth - bulle.offsetWidth - 8) + "px";
  bulle.style.top = (e.clientY - 34) + "px";
});

/* Histogramme vertical en SVG, une ou deux séries empilées, un seul axe.
 * series : [{ cle, libelle, couleur }] ; donnees : [{ etiquette, <cle>: nombre }] */
function histogramme(donnees, series) {
  if (!donnees.length) return '<p class="vide">Aucune donnée sur la période.</p>';
  const L = 560, H = 220, mg = 34, mb = 26, mh = 10;
  const max = Math.max(1, ...donnees.map(d => series.reduce((s, x) => s + (d[x.cle] || 0), 0)));
  // pas « rond » (1, 2, 5 × 10^n) pour 4 graduations entières
  const brut = max / 4, p10 = Math.pow(10, Math.floor(Math.log10(brut)));
  const pasG = Math.max(1, [1, 2, 5, 10].map(m => m * p10).find(v => v >= brut));
  const haut = pasG * 4;
  const larg = (L - mg) / donnees.length;
  const lb = Math.min(36, larg * 0.6);
  const y = v => H - mb - (v / haut) * (H - mb - mh);
  let svg = `<svg viewBox="0 0 ${L} ${H}" role="img">`;
  for (let i = 0; i <= 4; i++) {
    const v = pasG * i;
    svg += `<line class="grille-ligne" x1="${mg}" x2="${L}" y1="${y(v)}" y2="${y(v)}"/>`;
    svg += `<g class="axe"><text x="${mg - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text></g>`;
  }
  donnees.forEach((d, i) => {
    const x = mg + i * larg + (larg - lb) / 2;
    let base = 0;
    const detail = series.map(s => `${esc(s.libelle)} : <b>${d[s.cle] || 0}</b>`).join("<br>");
    series.forEach((s, k) => {
      const v = d[s.cle] || 0;
      if (!v) return;
      const y1 = y(base + v), y0 = y(base);
      const h = Math.max(0, y0 - y1 - (base > 0 ? 2 : 0));   // 2 px d'écart entre segments
      const dernier = series.slice(k + 1).every(t => !(d[t.cle]));
      const r = dernier ? Math.min(4, h / 2) : 0;
      svg += `<path class="barre-donnee" fill="${s.couleur}" data-bulle="${esc(d.etiquette)}<br>${esc(detail)}" d="M${x},${y0 - (base > 0 ? 2 : 0)} V${y1 + r} q0,-${r} ${r},-${r} H${x + lb - r} q${r},0 ${r},${r} V${y0 - (base > 0 ? 2 : 0)} Z"/>`;
      base += v;
    });
    svg += `<g class="axe"><text x="${x + lb / 2}" y="${H - 8}" text-anchor="middle">${esc(d.etiquette)}</text></g>`;
  });
  svg += `<line x1="${mg}" x2="${L}" y1="${H - mb}" y2="${H - mb}" stroke="#bbb"/></svg>`;
  const legende = series.length > 1
    ? `<div class="legende">${series.map(s => `<span style="--c:${s.couleur}">${esc(s.libelle)}</span>`).join("")}</div>` : "";
  return legende + `<div class="graphique">${svg}</div>`;
}
const jourCourt = j => new Date(j + "T12:00:00").toLocaleDateString("fr-FR", { weekday: "short", day: "2-digit", month: "2-digit" });

// ------------------------------------------------------------------ tableau de bord
async function pageTableauDeBord() {
  const d = await api("/api/tableau-de-bord");
  const k = d.kpi;
  const ordre = ["CRITIQUE", "HAUTE", "MOYENNE", "FAIBLE"];
  const couleurs = { CRITIQUE: "var(--critique)", HAUTE: "var(--haute)", MOYENNE: "var(--moyenne)", FAIBLE: "var(--faible)" };
  const sev = Object.fromEntries(d.parSeverite.map(s => [s._id, s.nb]));
  const maxSev = Math.max(1, ...Object.values(sev));
  contenu.innerHTML = `
    <h1>Tableau de bord</h1>
    <p class="sous-texte">Période : 7 jours jusqu'au ${esc(fmtDate(d.reference))}</p>
    <div class="grille g-kpi">
      <div class="carte kpi"><div class="valeur">${k.alertesOuvertes}</div><div class="libelle">Alertes ouvertes</div></div>
      <div class="carte kpi"><div class="valeur" style="color:var(--critique)">${k.alertesCritiquesOuvertes}</div><div class="libelle">⚠ Critiques ouvertes</div></div>
      <div class="carte kpi"><div class="valeur">${k.mesAlertes}</div><div class="libelle">Mes alertes en cours</div></div>
      <div class="carte kpi"><div class="valeur">${k.ipsBloquees}</div><div class="libelle">IP bloquées</div></div>
      <div class="carte kpi"><div class="valeur">${k.mttrHeures ?? "—"} h</div><div class="libelle">Temps moyen de résolution</div></div>
      <div class="carte kpi"><div class="valeur">${k.serveursSurveilles}</div><div class="libelle">Serveurs surveillés</div></div>
    </div>
    <div class="grille g-2">
      <div class="carte"><h2>Connexions par jour (Cassandra)</h2>
        ${histogramme(d.connexionsParJour.map(c => ({ etiquette: jourCourt(c.jour), succes: c.total - c.echecs, echecs: c.echecs })),
                      [{ cle: "succes", libelle: "Réussies", couleur: "var(--serie-1)" }, { cle: "echecs", libelle: "Échouées", couleur: "var(--serie-2)" }])}
      </div>
      <div class="carte"><h2>Alertes créées par jour</h2>
        ${histogramme(d.alertesParJour.map(a => ({ etiquette: jourCourt(a._id), total: a.total })), [{ cle: "total", libelle: "Alertes", couleur: "var(--serie-1)" }])}
      </div>
    </div>
    <div class="grille g-2">
      <div class="carte"><h2>Alertes ouvertes par sévérité</h2>
        <div class="barres-h">${ordre.map(s => `<div class="ligne" data-bulle="${s} : <b>${sev[s] || 0}</b> alerte(s)">
            <span>${badgeSev(s)}</span><div class="piste"><div class="rempli" style="width:${100 * (sev[s] || 0) / maxSev}%;background:${couleurs[s]}"></div></div>
            <span class="nb">${sev[s] || 0}</span></div>`).join("")}</div>
      </div>
      <div class="carte"><h2>IP les plus actives dans les alertes</h2>
        <table><thead><tr><th>IP source</th><th>Alertes</th><th>Événements</th><th>Serveurs visés</th></tr></thead><tbody>
        ${d.topIps.map(i => `<tr><td class="mono"><a href="#alertes?ip=${encodeURIComponent(i._id)}">${esc(i._id)}</a></td><td>${i.alertes}</td><td>${i.evenements}</td><td>${esc(i.serveurs.join(", "))}</td></tr>`).join("") || '<tr><td colspan="4" class="vide">Aucune</td></tr>'}
        </tbody></table>
      </div>
    </div>`;
}

// ------------------------------------------------------------------ alertes
async function pageAlertes() {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  contenu.innerHTML = `
    <h1>Alertes</h1>
    <form class="barre" id="filtres-alertes">
      <label>Statut<select name="statut"><option value="">Tous</option>${Object.keys(LIB_STATUT).slice(0, 4).map(s => `<option value="${s}">${LIB_STATUT[s]}</option>`).join("")}</select></label>
      <label>Sévérité<select name="severite"><option value="">Toutes</option>${["CRITIQUE", "HAUTE", "MOYENNE", "FAIBLE"].map(s => `<option>${s}</option>`).join("")}</select></label>
      <label>IP source<input name="ip" placeholder="ex. 203.0.113.45" value="${esc(params.get("ip") || "")}"></label>
      <label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" name="mes"> Mes alertes</label>
      <button class="btn btn-primaire">Filtrer</button>
    </form>
    <div class="carte"><div id="liste-alertes"></div></div>`;
  const form = $("#filtres-alertes");
  const charger = async (page = 1) => {
    const f = new FormData(form);
    const q = new URLSearchParams({ page, taille: 20 });
    ["statut", "severite", "ip"].forEach(c => f.get(c) && q.set(c, f.get(c)));
    if (f.get("mes")) q.set("mes", "true");
    const r = await api("/api/alertes?" + q);
    const pages = Math.max(1, Math.ceil(r.total / 20));
    $("#liste-alertes").innerHTML = `
      <table><thead><tr><th>Date</th><th>Sévérité</th><th>Alerte</th><th>Serveur</th><th>IP</th><th>Risque</th><th>Statut</th></tr></thead><tbody>
      ${r.alertes.map(a => `<tr class="cliquable" data-id="${esc(a._id)}">
        <td>${fmtDate(a.dateCreation)}</td><td>${badgeSev(a.severite)}</td><td>${esc(a.titre)}<br><small class="sous-texte">${esc(a.regle.code)} · ${a.nbEvenements} événement(s)</small></td>
        <td>${esc(a.serveurNom)}</td><td class="mono">${esc(a.ipSource)}</td><td>${a.scoreRisque}</td><td>${badgeSt(a.statut)}</td></tr>`).join("")
        || '<tr><td colspan="7" class="vide">Aucune alerte</td></tr>'}
      </tbody></table>
      <div class="barre" style="margin-top:12px">${r.total} alerte(s) — page ${r.page}/${pages}
        <button class="btn btn-petit" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>‹ Précédente</button>
        <button class="btn btn-petit" data-page="${page + 1}" ${page >= pages ? "disabled" : ""}>Suivante ›</button></div>`;
  };
  form.addEventListener("submit", e => { e.preventDefault(); charger(1); });
  $("#liste-alertes").addEventListener("click", e => {
    const b = e.target.closest("button[data-page]");
    if (b) return charger(Number(b.dataset.page));
    const tr = e.target.closest("tr[data-id]");
    if (tr) ouvrirAlerte(tr.dataset.id, () => charger());
  });
  await charger();
}

async function ouvrirAlerte(id, rafraichir) {
  const a = await api("/api/alertes/" + id);
  const moi = etat.utilisateur.login;
  const affecteeAMoi = a.analyste && a.analyste.login === moi;
  const peutModifier = estAdmin() || affecteeAMoi;
  const transitions = { NOUVELLE: ["EN_COURS"], EN_COURS: ["RESOLUE", "FAUX_POSITIF"], RESOLUE: ["EN_COURS"], FAUX_POSITIF: ["EN_COURS"] }[a.statut];
  let analystes = [];
  if (estAdmin()) analystes = await api("/api/analystes");
  ouvrirPanneau(`
    <h1>${esc(a.titre)}</h1>
    <div>${badgeSev(a.severite)} ${badgeSt(a.statut)} ${a.tags.map(t => `<span class="badge">${esc(t)}</span>`).join(" ")}</div>
    <p>${esc(a.description)}</p>
    <div class="meta">
      <div><span>Créée le</span>${fmtDate(a.dateCreation)}</div>
      <div><span>Règle</span>${esc(a.regle.code)} — ${esc(a.regle.nom)}</div>
      <div><span>Score de risque</span>${a.scoreRisque} / 100</div>
      <div><span>Serveur</span>${esc(a.serveur?.nomHote)} (${esc(a.serveur?.criticite)}, ${esc(a.serveur?.environnement)})</div>
      <div><span>IP source</span><span class="mono">${esc(a.ipSource)}</span>${a.ipSuspecte ? ` ⚠ réputation ${a.ipSuspecte.scoreReputation}${a.ipSuspecte.bloquee ? " (bloquée)" : ""}` : ""}</div>
      <div><span>Analyste</span>${a.analyste ? esc(a.analyste.prenom + " " + a.analyste.nom) : "Non affectée"}</div>
      ${a.dateCloture ? `<div><span>Clôturée le</span>${fmtDate(a.dateCloture)}</div>` : ""}
    </div>
    <div class="actions">
      ${a.statut === "NOUVELLE" && !estAdmin() ? '<button class="btn btn-primaire" data-action="prendre">Prendre en charge</button>' : ""}
      ${estAdmin() ? `<select id="choix-analyste"><option value="">Affecter à…</option>${analystes.map(x => `<option value="${esc(x._id)}">${esc(x.login)} (N${x.niveau}, ${esc(x.specialite)})</option>`).join("")}</select>
                      <button class="btn" data-action="affecter">Affecter</button>` : ""}
    </div>
    ${peutModifier && a.statut !== "NOUVELLE" || estAdmin() ? `
    <form id="form-suivi" class="formulaire" style="margin-bottom:18px">
      <label>Nouveau statut<select name="statut"><option value="">(commentaire seul)</option>${transitions.map(s => `<option value="${s}">${LIB_STATUT[s]}</option>`).join("")}</select></label>
      <label style="grid-column: span 2">Commentaire<input name="commentaire" required minlength="3" maxlength="1000" placeholder="Actions menées, conclusion…"></label>
      <button class="btn btn-primaire">Enregistrer</button>
    </form>` : ""}
    <h2>Historique de traitement</h2>
    ${a.suivis.length ? `<ul class="chronologie">${a.suivis.map(s => `<li><b>${fmtDate(s.date)}</b> — ${esc(s.analysteLogin)} · ${esc(s.action.replace("_", " ").toLowerCase())}
        ${s.ancienStatut !== s.nouveauStatut ? ` (${badgeSt(s.ancienStatut)} → ${badgeSt(s.nouveauStatut)})` : ""}<br>${esc(s.commentaire)}</li>`).join("")}</ul>` : '<p class="vide">Aucune action pour le moment.</p>'}
    <h2 style="margin-top:20px">Logs de preuve (lus dans Cassandra)</h2>
    <table><thead><tr><th>Horodatage</th><th>Login</th><th>Statut</th><th>Protocole</th><th>Erreur</th><th>Pays</th><th>User-agent</th><th>Score IA</th></tr></thead><tbody>
    ${a.logs.map(l => {
      const p = a.preuves.find(x => x.logId === l.log_id) || {};
      return `<tr><td>${fmtHeure(l.horodatage)}</td><td class="mono">${esc(l.login_tente)}</td><td>${badgeSt(l.statut)}</td><td>${esc(l.protocole)}:${esc(l.port)}</td>
        <td>${esc(l.code_erreur || "")}</td><td>${esc(l.pays)}</td><td class="mono">${esc(l.user_agent)}</td><td>${p.scoreIA != null ? p.scoreIA.toFixed(2) : "—"}</td></tr>`;
    }).join("") || '<tr><td colspan="8" class="vide">Logs introuvables</td></tr>'}
    </tbody></table>`);
  const corps = $("#panneau-corps");
  corps.querySelector("[data-action=prendre]")?.addEventListener("click", async () => {
    try { await api(`/api/alertes/${id}/prise-en-charge`, { method: "POST" }); notifier("Alerte prise en charge"); ouvrirAlerte(id, rafraichir); rafraichir?.(); }
    catch (err) { notifier(err.message, true); }
  });
  corps.querySelector("[data-action=affecter]")?.addEventListener("click", async () => {
    const v = $("#choix-analyste").value;
    if (!v) return;
    try { await api(`/api/alertes/${id}/affectation`, { method: "POST", body: { analysteId: v } }); notifier("Alerte affectée"); ouvrirAlerte(id, rafraichir); rafraichir?.(); }
    catch (err) { notifier(err.message, true); }
  });
  $("#form-suivi")?.addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      if (f.get("statut")) await api(`/api/alertes/${id}/statut`, { method: "POST", body: { statut: f.get("statut"), commentaire: f.get("commentaire") } });
      else await api(`/api/alertes/${id}/commentaires`, { method: "POST", body: { commentaire: f.get("commentaire") } });
      notifier("Suivi enregistré"); ouvrirAlerte(id, rafraichir); rafraichir?.();
    } catch (err) { notifier(err.message, true); }
  });
}

function ouvrirPanneau(html) {
  $("#panneau-corps").innerHTML = html;
  $("#panneau").classList.remove("masque");
}
$("#fermer-panneau").addEventListener("click", () => $("#panneau").classList.add("masque"));
$("#panneau").addEventListener("click", e => { if (e.target.id === "panneau") $("#panneau").classList.add("masque"); });
document.addEventListener("keydown", e => { if (e.key === "Escape") $("#panneau").classList.add("masque"); });

// ------------------------------------------------------------------ recherche de logs (Cassandra)
async function pageLogs() {
  const serveurs = await api("/api/serveurs");
  contenu.innerHTML = `
    <h1>Recherche de logs</h1>
    <p class="sous-texte">Chaque recherche interroge une seule partition Cassandra (serveur + jour, IP ou login).</p>
    <div class="grille g-2">
      <form class="carte formulaire" id="f-serveur"><h2 style="grid-column:1/-1">Par serveur et par jour</h2>
        <label>Serveur<select name="serveur">${serveurs.map(s => `<option>${esc(s.nomHote)}</option>`).join("")}</select></label>
        <label>Jour<input type="date" name="jour" value="2026-12-01" required></label>
        <button class="btn btn-primaire">Rechercher</button></form>
      <form class="carte formulaire" id="f-ip"><h2 style="grid-column:1/-1">Par adresse IP ou par compte</h2>
        <label>IP source<input name="ip" placeholder="203.0.113.45"></label>
        <label>Statut<select name="statut"><option value="ECHEC">Échecs</option><option value="SUCCES">Succès</option></select></label>
        <label>ou Login<input name="login" placeholder="root"></label>
        <button class="btn btn-primaire">Rechercher</button></form>
    </div>
    <div class="carte"><div id="resultats-logs"><p class="vide">Lancez une recherche.</p></div></div>`;
  const afficher = logs => {
    $("#resultats-logs").innerHTML = `<p class="sous-texte">${logs.length} log(s)</p>
      <table><thead><tr><th>Horodatage</th><th>Serveur</th><th>Login</th><th>IP source</th><th>Protocole</th><th>Statut</th><th>Erreur</th><th>Pays</th></tr></thead><tbody>
      ${logs.map(l => `<tr><td>${fmtHeure(l.horodatage)}</td><td>${esc(l.serveur_id)}</td><td class="mono">${esc(l.login_tente)}</td><td class="mono">${esc(l.ip_source)}</td>
        <td>${esc(l.protocole)}</td><td>${badgeSt(l.statut)}</td><td>${esc(l.code_erreur || "")}</td><td>${esc(l.pays)}</td></tr>`).join("") || '<tr><td colspan="8" class="vide">Aucun log</td></tr>'}
      </tbody></table>`;
  };
  $("#f-serveur").addEventListener("submit", async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try { afficher(await api(`/api/logs/serveur/${encodeURIComponent(f.get("serveur"))}?jour=${f.get("jour")}`)); } catch (err) { notifier(err.message, true); }
  });
  $("#f-ip").addEventListener("submit", async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try {
      if (f.get("ip")) afficher((await api(`/api/logs/ip/${encodeURIComponent(f.get("ip").trim())}?statut=${f.get("statut")}`)).map(l => ({ ...l, ip_source: f.get("ip").trim(), statut: f.get("statut") })));
      else if (f.get("login")) afficher(await api(`/api/logs/login/${encodeURIComponent(f.get("login").trim())}`));
    } catch (err) { notifier(err.message, true); }
  });
}

// ------------------------------------------------------------------ IP suspectes
async function pageIps() {
  const ips = await api("/api/ips-suspectes");
  contenu.innerHTML = `
    <h1>IP suspectes</h1>
    <form class="carte formulaire" id="f-ip-ajout" style="margin-bottom:16px">
      <label>Adresse IP<input name="adresseIP" required></label>
      <label>Score (0-100)<input name="scoreReputation" type="number" min="0" max="100" value="70" required></label>
      <label>Pays (code)<input name="pays" maxlength="2" placeholder="RU"></label>
      <label>Motif<input name="motif" required minlength="3"></label>
      ${estAdmin() ? '<label style="flex-direction:row;gap:6px;align-items:center"><input type="checkbox" name="bloquee"> Bloquer</label>' : ""}
      <button class="btn btn-primaire">Signaler l'IP</button>
    </form>
    <div class="carte" id="table-ips"><table><thead><tr><th>IP</th><th>Pays</th><th>Score</th><th>Motif</th><th>Origine</th><th>Expire le</th><th>État</th>${estAdmin() ? "<th></th>" : ""}</tr></thead><tbody>
    ${ips.map(i => `<tr><td class="mono">${esc(i.adresseIP)}</td><td>${esc(i.pays || "")}</td><td>${Math.round(i.scoreReputation)}</td><td>${esc(i.motif)}</td>
      <td><span class="badge">${esc(i.origine)}</span></td><td>${fmtDate(i.dateExpiration)}</td>
      <td>${i.bloquee ? '<span class="badge st-ECHEC">⛔ Bloquée</span>' : '<span class="badge">Surveillée</span>'}</td>
      ${estAdmin() ? `<td><button class="btn btn-petit" data-bloquer="${esc(i._id)}" data-etat="${!i.bloquee}">${i.bloquee ? "Débloquer" : "Bloquer"}</button>
        <button class="btn btn-petit btn-danger" data-suppr="${esc(i._id)}">Supprimer</button></td>` : ""}</tr>`).join("")}
    </tbody></table></div>`;
  $("#f-ip-ajout").addEventListener("submit", async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try {
      await api("/api/ips-suspectes", { method: "POST", body: { adresseIP: f.get("adresseIP").trim(), scoreReputation: Number(f.get("scoreReputation")),
        pays: f.get("pays") || null, motif: f.get("motif"), bloquee: !!f.get("bloquee") } });
      notifier("IP ajoutée"); pageIps();
    } catch (err) { notifier(err.message, true); }
  });
  $("#table-ips").addEventListener("click", async e => {
    const b = e.target.closest("[data-bloquer]"), s = e.target.closest("[data-suppr]");
    try {
      if (b) { await api("/api/ips-suspectes/" + b.dataset.bloquer, { method: "PATCH", body: { bloquee: b.dataset.etat === "true" } }); pageIps(); }
      if (s && confirm("Supprimer cette IP de la liste ?")) { await api("/api/ips-suspectes/" + s.dataset.suppr, { method: "DELETE" }); pageIps(); }
    } catch (err) { notifier(err.message, true); }
  });
}

// ------------------------------------------------------------------ serveurs
async function pageServeurs() {
  const serveurs = await api("/api/serveurs");
  contenu.innerHTML = `
    <h1>Serveurs surveillés</h1>
    ${estAdmin() ? `<form class="carte formulaire" id="f-serveur-ajout" style="margin-bottom:16px">
      <label>Nom d'hôte<input name="nomHote" required pattern="[a-z0-9-]{3,50}" placeholder="srv-app-01"></label>
      <label>Adresse IP<input name="adresseIP" required placeholder="10.10.9.10"></label>
      <label>Système<input name="systemeExploitation" required value="Ubuntu Server 24.04"></label>
      <label>Environnement<select name="environnement"><option>PRODUCTION</option><option>PREPRODUCTION</option><option>TEST</option></select></label>
      <label>Criticité<select name="criticite"><option>MOYENNE</option><option>HAUTE</option><option>CRITIQUE</option><option>FAIBLE</option></select></label>
      <label>Application SSH (port)<input name="portSsh" type="number" value="22" min="1" max="65535"></label>
      <button class="btn btn-primaire">Ajouter</button></form>` : ""}
    <div class="carte"><table><thead><tr><th>Serveur</th><th>IP</th><th>Système</th><th>Env.</th><th>Criticité</th><th>Applications</th><th>Statut</th></tr></thead><tbody>
    ${serveurs.map(s => `<tr><td><b>${esc(s.nomHote)}</b><br><small class="sous-texte">${esc(s.localisation || "")}</small></td><td class="mono">${esc(s.adresseIP)}</td>
      <td>${esc(s.systemeExploitation)}</td><td>${esc(s.environnement)}</td><td>${badgeSev(s.criticite)}</td>
      <td>${s.applications.map(a => `<span class="badge">${esc(a.type)} ${esc(a.nom)} :${a.port}</span>`).join(" ")}</td>
      <td>${estAdmin() ? `<select data-statut="${esc(s._id)}">${["ACTIF", "MAINTENANCE", "HORS_SERVICE"].map(x => `<option ${x === s.statut ? "selected" : ""}>${x}</option>`).join("")}</select>` : esc(s.statut)}</td></tr>`).join("")}
    </tbody></table></div>`;
  $("#f-serveur-ajout")?.addEventListener("submit", async e => {
    e.preventDefault(); const f = new FormData(e.target);
    try {
      await api("/api/serveurs", { method: "POST", body: { nomHote: f.get("nomHote"), adresseIP: f.get("adresseIP"), systemeExploitation: f.get("systemeExploitation"),
        environnement: f.get("environnement"), criticite: f.get("criticite"), localisation: "Datacenter Casablanca",
        applications: [{ nom: "OpenSSH", type: "SSH", version: "9.6p1", port: Number(f.get("portSsh")) }] } });
      notifier("Serveur ajouté"); pageServeurs();
    } catch (err) { notifier(err.message, true); }
  });
  contenu.querySelectorAll("[data-statut]").forEach(sel => sel.addEventListener("change", async () => {
    try { await api("/api/serveurs/" + sel.dataset.statut, { method: "PATCH", body: { statut: sel.value } }); notifier("Statut mis à jour"); }
    catch (err) { notifier(err.message, true); }
  }));
}

// ------------------------------------------------------------------ règles
async function pageRegles() {
  const regles = await api("/api/regles");
  contenu.innerHTML = `
    <h1>Règles de détection</h1>
    <div class="carte"><table><thead><tr><th>Code</th><th>Règle</th><th>Type</th><th>Paramètres</th><th>Sévérité</th><th>Déclenchements</th><th>Active</th></tr></thead><tbody>
    ${regles.map(r => {
      const p = [r.seuil ? `${r.seuil} échecs / ${r.fenetreMinutes} min` : "", r.plageHoraire ? `plage ${r.plageHoraire}` : "", r.seuilScore ? `score ≥ ${r.seuilScore}` : "",
                 r.protocoles?.length ? r.protocoles.join(", ") : "", r.loginsCibles?.length ? "comptes : " + r.loginsCibles.join(", ") : "",
                 r.exceptions?.length ? "sauf " + r.exceptions.join(", ") : ""].filter(Boolean).join(" · ");
      return `<tr><td><b>${esc(r.code)}</b></td><td>${esc(r.nom)}<br><small class="sous-texte">${esc(r.description)}</small></td><td><span class="badge">${esc(r.type)}</span></td>
        <td>${esc(p)}</td><td>${badgeSev(r.severite)}</td><td>${r.nbDeclenchements}</td>
        <td>${estAdmin() ? `<input type="checkbox" data-regle="${esc(r._id)}" ${r.active ? "checked" : ""} aria-label="Activer">` : (r.active ? "Oui" : "Non")}</td></tr>`;
    }).join("")}
    </tbody></table></div>`;
  contenu.querySelectorAll("[data-regle]").forEach(c => c.addEventListener("change", async () => {
    try { await api("/api/regles/" + c.dataset.regle, { method: "PATCH", body: { active: c.checked } }); notifier(c.checked ? "Règle activée" : "Règle désactivée"); }
    catch (err) { notifier(err.message, true); c.checked = !c.checked; }
  }));
}

// ------------------------------------------------------------------ module IA
async function pageIA() {
  const modeles = await api("/api/ia/modeles");
  const actif = modeles.find(m => m.actif);
  contenu.innerHTML = `
    <h1>Module d'intelligence artificielle</h1>
    <div class="grille g-2">
      <div class="carte"><h2>Modèle actif</h2>
        ${actif ? `<div class="meta">
          <div><span>Version</span><b>${esc(actif.version)}</b></div><div><span>Algorithme</span>${esc(actif.algorithme)}</div>
          <div><span>Entraîné le</span>${fmtDate(actif.dateEntrainement)}</div><div><span>Logs d'entraînement</span>${actif.nbLogsEntrainement}</div>
          <div><span>Seuil d'anomalie</span>${actif.seuilAnomalie}</div>
          <div><span>Précision / rappel</span>${actif.precision ?? "—"} / ${actif.rappel ?? "—"}</div>
          ${actif.tauxDetectionIncidents != null ? `<div><span>Attaques détectées</span>${Math.round(actif.tauxDetectionIncidents * 100)} %</div>` : ""}
        </div>
        <p class="sous-texte">Caractéristiques : ${esc(actif.caracteristiques.join(", "))}</p>` : '<p class="vide">Aucun modèle actif</p>'}
        ${estAdmin() ? `<div class="actions">
          <label>Période à analyser<select id="jours-analyse"><option value="1">Aujourd'hui</option><option value="7">7 derniers jours</option><option value="30">30 derniers jours</option></select></label>
          <button class="btn btn-primaire" id="btn-analyser">Lancer l'analyse</button>
          <button class="btn" id="btn-entrainer">Réentraîner le modèle</button></div>
          <pre class="bilan masque" id="bilan"></pre>` : '<p class="sous-texte">Le lancement de l\'analyse est réservé aux administrateurs.</p>'}
      </div>
      <div class="carte"><h2>Connexions les plus anormales d'un jour</h2>
        <form class="barre" id="f-scores"><label>Jour<input type="date" name="jour" value="2026-12-01"></label><button class="btn">Afficher</button></form>
        <div id="scores"></div></div>
    </div>
    <div class="carte"><h2>Historique des modèles</h2><table><thead><tr><th>Version</th><th>Algorithme</th><th>Entraîné le</th><th>Logs</th><th>Seuil</th><th>Précision</th><th>Commentaire</th><th>Actif</th></tr></thead><tbody>
      ${modeles.map(m => `<tr><td><b>${esc(m.version)}</b></td><td>${esc(m.algorithme)}</td><td>${fmtDate(m.dateEntrainement)}</td><td>${m.nbLogsEntrainement ?? "—"}</td><td>${m.seuilAnomalie}</td>
        <td>${m.precision ?? "—"}</td><td>${esc(m.commentaire || "")}</td><td>${m.actif ? "✔" : ""}</td></tr>`).join("")}
    </tbody></table></div>`;
  const chargerScores = async jour => {
    const s = await api("/api/ia/scores?limite=15&jour=" + jour);
    $("#scores").innerHTML = `<table><thead><tr><th>Score</th><th>Heure</th><th>Serveur</th><th>Login</th><th>IP</th><th>Statut</th></tr></thead><tbody>
      ${s.map(x => `<tr><td><b>${x.score.toFixed(3)}</b></td><td>${fmtHeure(x.horodatage)}</td><td>${esc(x.serveur_id)}</td><td class="mono">${esc(x.login_tente)}</td>
        <td class="mono">${esc(x.ip_source)}</td><td>${badgeSt(x.statut)}</td></tr>`).join("") || '<tr><td colspan="6" class="vide">Aucun score pour ce jour (lancez une analyse)</td></tr>'}</tbody></table>`;
  };
  $("#f-scores").addEventListener("submit", e => { e.preventDefault(); chargerScores(new FormData(e.target).get("jour")); });
  chargerScores("2026-12-01");
  $("#btn-analyser")?.addEventListener("click", async e => {
    e.target.disabled = true; e.target.textContent = "Analyse en cours…";
    try {
      const b = await api("/api/ia/analyser", { method: "POST", body: { jours: Number($("#jours-analyse").value) } });
      const pre = $("#bilan"); pre.classList.remove("masque");
      pre.textContent = `Période analysée : ${b.periode}\nLogs analysés : ${b.logsAnalyses} (historique : ${b.logsHistorique})\nModèle : ${b.modele || "—"}\n`
        + `Logs jugés suspects par l'IA : ${b.logsSuspectsIA ?? 0}\nNouvelles alertes : ${b.alertesCreees} ${JSON.stringify(b.parRegle)}\nIP ajoutées à la liste : ${b.ipsAjoutees}`;
      notifier(`${b.alertesCreees} nouvelle(s) alerte(s)`);
    } catch (err) { notifier(err.message, true); }
    e.target.disabled = false; e.target.textContent = "Lancer l'analyse";
  });
  $("#btn-entrainer")?.addEventListener("click", async e => {
    e.target.disabled = true;
    try { const m = await api("/api/ia/entrainer", { method: "POST" }); notifier(`Modèle ${m.version} entraîné sur ${m.nbLogsEntrainement} logs`); pageIA(); }
    catch (err) { notifier(err.message, true); e.target.disabled = false; }
  });
}

// ------------------------------------------------------------------ utilisateurs (ADMIN)
async function pageUtilisateurs() {
  const us = await api("/api/utilisateurs");
  contenu.innerHTML = `
    <h1>Utilisateurs</h1>
    <form class="carte formulaire" id="f-util" style="margin-bottom:16px" autocomplete="off">
      <label>Login<input name="login" required pattern="[a-z0-9._\\-]{3,30}"></label>
      <label>Prénom<input name="prenom" required></label><label>Nom<input name="nom" required></label>
      <label>E-mail<input name="email" type="email" required></label>
      <label>Rôle<select name="role"><option>ANALYSTE</option><option>ADMIN</option></select></label>
      <label>Niveau<select name="niveau"><option>1</option><option>2</option><option>3</option></select></label>
      <label>Mot de passe<input name="motDePasse" type="password" required minlength="10" title="10 caractères, minuscule, majuscule, chiffre et caractère spécial"></label>
      <button class="btn btn-primaire">Créer le compte</button></form>
    <div class="carte"><table><thead><tr><th>Login</th><th>Nom</th><th>Rôle</th><th>Niveau / spécialité</th><th>Dernière connexion</th><th>Échecs</th><th>État</th></tr></thead><tbody>
    ${us.map(u => `<tr><td class="mono">${esc(u.login)}</td><td>${esc(u.prenom)} ${esc(u.nom)}<br><small class="sous-texte">${esc(u.email)}</small></td>
      <td><span class="badge">${esc(u.role)}</span></td><td>${u.niveau ? "N" + u.niveau + " · " + esc(u.specialite) : "—"}</td>
      <td>${fmtDate(u.derniereConnexion)}</td><td>${u.tentativesEchouees}</td>
      <td>${u.login === etat.utilisateur.login ? "Vous" : `<button class="btn btn-petit ${u.actif ? "btn-danger" : ""}" data-compte="${esc(u._id)}" data-actif="${!u.actif}">${u.actif ? "Désactiver" : "Réactiver"}</button>`}
        ${u.actif ? "" : ' <span class="badge st-ECHEC">🔒 Verrouillé</span>'}</td></tr>`).join("")}
    </tbody></table></div>`;
  $("#f-util").addEventListener("submit", async e => {
    e.preventDefault(); const f = Object.fromEntries(new FormData(e.target));
    f.niveau = Number(f.niveau);
    try { await api("/api/utilisateurs", { method: "POST", body: f }); notifier("Compte créé (mot de passe haché avec bcrypt)"); pageUtilisateurs(); }
    catch (err) { notifier(err.message, true); }
  });
  contenu.querySelectorAll("[data-compte]").forEach(b => b.addEventListener("click", async () => {
    try { await api("/api/utilisateurs/" + b.dataset.compte, { method: "PATCH", body: { actif: b.dataset.actif === "true" } }); pageUtilisateurs(); }
    catch (err) { notifier(err.message, true); }
  }));
}

// ------------------------------------------------------------------ journal des accès (ADMIN)
async function pageJournal() {
  contenu.innerHTML = `
    <h1>Journal des accès</h1>
    <form class="barre" id="f-journal">
      <label>Login<input name="login"></label>
      <label>Action<select name="action"><option value="">Toutes</option>${["CONNEXION", "DECONNEXION", "CONSULTATION", "CREATION", "MODIFICATION", "SUPPRESSION", "ACCES_REFUSE"].map(a => `<option>${a}</option>`).join("")}</select></label>
      <label>Résultat<select name="resultat"><option value="">Tous</option><option>SUCCES</option><option>ECHEC</option><option>REFUSE</option></select></label>
      <button class="btn btn-primaire">Filtrer</button></form>
    <div class="carte" id="journal"></div>`;
  const charger = async () => {
    const f = new FormData($("#f-journal"));
    const q = new URLSearchParams({ limite: 200 });
    ["login", "action", "resultat"].forEach(c => f.get(c) && q.set(c, f.get(c)));
    const j = await api("/api/journal-acces?" + q);
    $("#journal").innerHTML = `<table><thead><tr><th>Horodatage</th><th>Login</th><th>Rôle</th><th>Action</th><th>Ressource</th><th>IP</th><th>Résultat</th><th>Détails</th></tr></thead><tbody>
      ${j.map(x => `<tr><td>${fmtHeure(x.horodatage)}</td><td class="mono">${esc(x.login)}</td><td>${esc(x.role || "")}</td><td>${esc(x.action)}</td>
        <td class="mono">${esc(x.methode || "")} ${esc(x.ressource)}</td><td class="mono">${esc(x.adresseIP)}</td>
        <td><span class="badge ${x.resultat === "SUCCES" ? "st-SUCCES" : "st-ECHEC"}">${esc(x.resultat)}</span></td><td>${esc(x.details || "")}</td></tr>`).join("")}
      </tbody></table>`;
  };
  $("#f-journal").addEventListener("submit", e => { e.preventDefault(); charger(); });
  await charger();
}

// ------------------------------------------------------------------ démarrage
if (etat.jeton && etat.utilisateur) demarrer();
