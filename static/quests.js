/* FOXWORX Bounty Quests: the Quest Board, the Scheme-only lock and the Report Forge.
 *
 * Data comes from the h1 toolkit (the Bounty Radar's database) through /api/quests.
 * Nothing here submits a report: "Submit" types `h1 report submit <draft>` into the Shadow Console,
 * where h1 previews the report and waits for you to type `submit`.
 * All text is set with textContent; nothing from HackerOne is parsed as HTML.
 */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const el = (tag, cls, value) => { const x = document.createElement(tag); if (cls) x.className = cls; if (value != null) x.textContent = value; return x; };
  const fx = () => window.foxworx;
  const api = (...a) => fx().api(...a);
  const toast = m => fx()?.toast(m);
  const money = v => v ? '$' + Math.round(v).toLocaleString() : '';
  const SEV = {critical: 'bad', high: 'warn', medium: 'blue', low: 'muted', none: 'muted'};
  const shq = s => "'" + String(s).replaceAll("'", "'\\''") + "'";
  const Q = {board: null, sel: '', detail: null, details: {}, engId: '', forgePath: '', forgeDirty: false, loading: false};

  // ------------------------------------------------------------------ Quest Board
  async function loadBoard(force) {
    if (Q.loading) return;
    Q.loading = true;
    try {
      const params = new URLSearchParams({all: $('quest-all').checked, closed: $('quest-closed').checked, q: $('quest-search').value.trim()});
      Q.board = await api('/api/quests?' + params);
      $('quest-error').hidden = true;
      renderBoard();
    } catch (e) {
      $('quest-error').hidden = false;
      $('quest-error').textContent = 'Quest Board unavailable: ' + e.message;
    } finally { Q.loading = false; }
    if (force && Q.sel) selectQuest(Q.sel, true).catch(() => {});
  }

  function renderBoard() {
    const b = Q.board;
    if (!b) return;
    const accepted = Object.keys(b.accepted || {}).length;
    const counter = $('quest-count');
    counter.hidden = !accepted; counter.textContent = String(accepted);
    const stats = [['OPEN BOUNTY', b.stats?.open_bounty], ['FRESH ≤60D', b.stats?.fresh], ['NEW ASSETS 30D', b.stats?.new_assets_30d], ['QUESTS ACCEPTED', accepted]];
    $('quest-stats').replaceChildren(...stats.map(([k, v]) => { const d = el('div', 'quest-stat'); d.append(el('strong', '', String(v ?? '–')), el('small', '', k)); return d; }));
    $('quest-sync').textContent = b.last_sync ? 'last sync ' + b.last_sync.replace('T', ' ').slice(0, 16) + ' UTC' : '';
    const list = $('quest-list');
    list.replaceChildren(...b.programs.map((p, i) => {
      const row = el('button', 'quest-row' + (p.handle === Q.sel ? ' selected' : ''));
      row.type = 'button'; row.setAttribute('role', 'option'); row.setAttribute('aria-selected', String(p.handle === Q.sel));
      const score = el('span', 'quest-score');
      const barEl = el('span', 'quest-bar'); const fill = el('span'); fill.style.width = Math.max(0, Math.min(100, (p.score - 40) / 60 * 100)) + '%'; barEl.append(fill);
      score.append(el('strong', '', (p.score ?? 0).toFixed(1)), barEl);
      const name = el('span', 'quest-name'); name.append(el('strong', '', p.name || p.handle), el('small', 'muted', `${p.web_assets ?? 0} web · ${p.wildcards ?? 0} wildcard · ${p.pay_count || 0} paid ${money(p.pay_median) ? '· median ' + money(p.pay_median) : ''}`));
      const flags = el('span', 'quest-flags');
      if (b.accepted?.[p.handle]) flags.append(el('span', 'qflag good', '✓ accepted'));
      if (p.automation === 'restricted') flags.append(el('span', 'qflag warn', '🔒 Scheme only'));
      if (p.fresh) flags.append(el('span', 'qflag good', 'NEW'));
      if (p.new_assets_30d) flags.append(el('span', 'qflag good', `+${p.new_assets_30d} assets`));
      if (p.gold_standard) flags.append(el('span', 'qflag', 'GSSH'));
      if (p.fast_payments) flags.append(el('span', 'qflag', 'FAST'));
      row.append(el('span', 'quest-rank muted', String(i + 1)), score, name, el('span', 'quest-sev ' + (SEV[p.max_sev] || ''), p.max_sev || ''), flags);
      row.onclick = () => selectQuest(p.handle).catch(e => toast(e.message));
      return row;
    }));
    if (!b.programs.length) list.append(el('p', 'hint', 'No programs match. Try another search or include paused / no-bounty programs.'));
    const icons = {new_program: '◆', new_scope: '+', scope_bounty: '$', bounties_on: '$', state: '↺', hunt: '◎', scope_removed: '−', recon: '⌖'};
    $('quest-feed').replaceChildren(...(b.changes || []).map(c => {
      const r = el('button', 'quest-feed-row'); r.type = 'button';
      r.append(el('span', 'muted', (c.ts || '').slice(5, 16).replace('T', ' ')), el('span', 'gold', icons[c.kind] || '·'), el('strong', '', c.handle), el('span', '', c.detail));
      r.onclick = () => selectQuest(c.handle).catch(e => toast(e.message));
      return r;
    }));
  }

  async function quest(handle, force) {
    if (!force && Q.details[handle]) return Q.details[handle];
    Q.details[handle] = await api('/api/quests/' + encodeURIComponent(handle));
    return Q.details[handle];
  }

  async function selectQuest(handle, force) {
    Q.sel = handle;
    if (fx() && document.getElementById('view-quests').hidden) fx().switchTab('quests');
    renderBoard();
    const box = $('quest-detail');
    box.replaceChildren(el('p', 'hint', 'Reading the quest…'));
    const d = await quest(handle, force);
    if (Q.sel !== handle) return;
    Q.detail = d;
    const p = d.program, r = d.rules, b = d.borders;
    const head = el('div', 'rpg-card-head');
    const t = el('div'); t.append(el('span', 'eyebrow', `${handle} · ${p.submission_state || ''} · started ${(p.started_at || '').slice(0, 10)}`), el('h2', '', p.name || handle));
    head.append(t, el('span', 'quest-score big', (p.score ?? 0).toFixed(1)));
    const rules = el('div', 'quest-rules ' + (r.automation === 'restricted' ? 'restricted' : 'allowed'));
    rules.append(el('strong', '', r.automation === 'restricted' ? '🔒 Automation restricted: Scheme mode only. The Fox proposes, you approve each command. No unattended Hunt.' : '🐇 Automation allowed within the policy: Hunt (Rabbit Hole) is available inside the borders.'));
    if (r.header) rules.append(el('div', '', `Research header on every request: ${r.header[0]}: ${r.header[1]}`));
    if (r.rps) rules.append(el('div', '', `Rate limit: at most ${r.rps} requests per second`));
    (r.notes || []).forEach(n => rules.append(el('div', 'muted small', n)));
    const actions = el('div', 'btns');
    const acc = el('button', 'primary', d.accepted ? '↻ Refresh borders from HackerOne' : '⚔ Accept quest');
    acc.onclick = () => accept(handle).catch(e => toast(e.message));
    actions.append(acc);
    if (d.accepted) {
      const open = el('button', '', '📜 Open contract'); open.onclick = () => useEngagement(d.accepted, 'camp');
      const forge = el('button', '', '📝 Report Forge'); forge.onclick = () => useEngagement(d.accepted, 'evidence');
      actions.append(open, forge);
    }
    const link = el('a', 'button-like', 'Open on HackerOne ↗'); link.href = 'https://hackerone.com/' + encodeURIComponent(handle); link.target = '_blank'; link.rel = 'noopener noreferrer';
    actions.append(link);
    const reasons = el('ul', 'quest-reasons');
    (p.reasons || []).forEach(x => reasons.append(el('li', /paused|only|closed/.test(x) ? 'warn' : '', x)));
    const borderBox = el('div', 'quest-borders');
    borderBox.append(el('h3', '', `Quest borders · ${b.include.length} in scope · ${b.exclude.length} excluded`));
    const inc = el('details'); inc.append(el('summary', '', 'Show in-scope borders'), el('pre', 'quest-pre', b.include.join('\n') || '–')); borderBox.append(inc);
    if (b.exclude.length) { const ex = el('details'); ex.append(el('summary', '', 'Show exclusions (forbidden ground)'), el('pre', 'quest-pre', b.exclude.join('\n'))); borderBox.append(ex); }
    if (b.no_bounty.length) borderBox.append(el('p', 'hint', 'In scope but no bounty (left out): ' + b.no_bounty.join(', ')));
    if (b.other.length) borderBox.append(el('p', 'hint', 'Other in-scope assets (not network targets): ' + b.other.join('; ')));
    if (b.skipped.length) borderBox.append(el('p', 'notice', 'Could not be expressed as borders, check manually: ' + b.skipped.join(', ')));
    const intel = el('div', 'quest-intel');
    if (d.recon) intel.append(el('p', 'small', `⌖ Recon ${d.recon.run_at.slice(0, 10)}: ${d.recon.stats?.hosts ?? 0} hosts · ${d.recon.stats?.live ?? 0} live · ${d.recon.stats?.interesting ?? 0} interesting URLs${d.recon.stats?.dangling ? ' · ' + d.recon.stats.dangling + ' dangling CNAME' : ''} · ${d.recon.dir}`));
    if (d.hunt) intel.append(el('p', 'small', `◎ Hunt ${d.hunt.run_at.slice(0, 10)} (${d.hunt.mode}): ${d.hunt.hosts} hosts · ${d.hunt.live} live · ${d.hunt.findings} nuclei hits${d.hunt.leads ? ' · leads: ' + d.hunt.leads : ''}`));
    if (!d.recon && !d.hunt) intel.append(el('p', 'hint', `No recon or hunt yet. From the Shadow Console: h1 recon --only ${handle}`));
    const pay = el('div', 'quest-payouts');
    pay.append(el('h3', '', `Rewards · ${p.pay_count || 0} paid${p.pay_median ? ' · median ' + money(p.pay_median) : ''}${p.pay_max ? ' · max ' + money(p.pay_max) : ''}`));
    (d.payouts || []).slice(0, 8).forEach(x => { const row = el('div', 'quest-pay'); row.append(el('span', 'gold', money(x.amount)), el('span', SEV[x.severity] || '', x.severity || ''), el('span', '', x.title || '(undisclosed title)')); pay.append(row); });
    box.replaceChildren(head, rules, actions, reasons, borderBox, intel, pay);
  }

  async function accept(handle) {
    const r = await api('/api/quests/' + encodeURIComponent(handle) + '/accept', 'POST', {});
    Q.details[handle] = null;
    toast(r.refreshed ? 'Quest borders refreshed from HackerOne.' : `Quest accepted: ${r.engagement.name}. Borders: ${r.borders.include.length} assets.`);
    await fx().refreshEngagements(r.engagement.id);
    Q.board = null;
    await loadBoard();
    await selectQuest(handle, true);
  }

  async function useEngagement(id, page) {
    if ($('engagement-select').value !== id) await fx().refreshEngagements(id);
    fx().switchTab(page);
  }

  // ------------------------------------------------------------------ Scheme-only lock
  function lock() {
    const eng = fx()?.currentEngagement?.();
    const q = eng?.quest;
    const pill = $('quest-pill');
    pill.hidden = !q;
    if (q) {
      pill.textContent = q.automation === 'restricted' ? `🔒 Quest ${q.handle} · Scheme only` : `📜 Quest ${q.handle}`;
      pill.className = 'quest-pill ' + (q.automation === 'restricted' ? 'restricted' : '');
    }
    const hunt = document.querySelector('#ai-mode option[value="rabbit"]');
    const restricted = q?.automation === 'restricted';
    if (hunt) {
      hunt.disabled = restricted;
      hunt.textContent = restricted ? '🐇 Hunt · disabled: this program restricts automation' : '🐇 Hunt · Rabbit Hole: keeps adapting until solved or blocked';
    }
    if (restricted && $('ai-mode').value === 'rabbit') {
      $('ai-mode').value = 'copilot';
      $('ai-mode').dispatchEvent(new Event('change'));
      toast('This bounty program restricts automation, so the Fox switched to Scheme mode: you review each command.');
    }
    if (eng?.id !== Q.engId) { Q.engId = eng?.id || ''; forge().catch(() => {}); }
  }

  // ------------------------------------------------------------------ Report Forge
  async function forge() {
    const eng = fx()?.currentEngagement?.();
    const q = eng?.quest;
    $('forge-noquest').hidden = !!q;
    $('forge-body').hidden = !q;
    if (!q) return;
    $('forge-program').textContent = q.handle;
    const [reports, detail, jobs] = await Promise.all([
      api('/api/quest-reports?handle=' + encodeURIComponent(q.handle)),
      quest(q.handle).catch(() => null),
      api('/api/jobs?engagement_id=' + encodeURIComponent(eng.id)).catch(() => [])]);
    const list = $('forge-list');
    list.replaceChildren(...reports.reports.map(r => {
      const b = el('button', 'forge-item'); b.type = 'button';
      b.append(el('span', 'qflag ' + (r.status === 'submitted' ? 'good' : ''), r.status || 'draft'), el('span', SEV[r.severity] || '', r.severity), el('strong', '', r.title || '(untitled)'), el('small', 'muted', r.modified.replace('T', ' ')));
      b.onclick = () => openDraft(r.path).catch(e => toast(e.message));
      return b;
    }));
    if (!reports.reports.length) list.append(el('p', 'hint', 'No drafts yet for this program.'));
    const assets = detail ? detail.scopes.filter(s => s.submission).map(s => s.identifier) : [];
    const sel = $('forge-asset');
    const keep = sel.value;
    sel.replaceChildren(el('option', '', ''), ...assets.map(a => { const o = el('option', '', a); o.value = a; return o; }));
    sel.firstChild.value = ''; sel.firstChild.textContent = assets.length ? 'Choose the affected asset' : 'No scope loaded';
    if (keep) sel.value = keep;
    $('forge-jobs').replaceChildren(...(jobs.length ? jobs.slice(0, 30).map(j => {
      const l = el('label', 'check'); const c = el('input'); c.type = 'checkbox'; c.value = j.id; c.name = 'forge-job';
      l.append(c, document.createTextNode(` ${j.tool} · ${j.status.replaceAll('_', ' ')} · ${(j.created || '').replace('T', ' ').slice(0, 16)}`));
      return l;
    }) : [el('p', 'hint', 'No battles in this contract yet.')]));
  }

  async function openDraft(path) {
    const r = await api('/api/quest-reports/read?path=' + encodeURIComponent(path));
    Q.forgePath = r.path; Q.forgeDirty = false;
    $('forge-editor').hidden = false;
    $('forge-path').textContent = r.path;
    $('forge-md').value = r.markdown;
    const submitted = r.front?.status === 'submitted';
    $('forge-md').readOnly = submitted;
    $('forge-save').disabled = submitted;
    $('forge-submit').disabled = submitted;
    $('forge-md').focus();
  }

  async function saveDraft() {
    if (!Q.forgePath) return;
    await api('/api/quest-reports', 'PUT', {path: Q.forgePath, markdown: $('forge-md').value});
    Q.forgeDirty = false;
    toast('Draft saved.');
    await forge();
  }

  function wire() {
    if (!fx()) { setTimeout(wire, 200); return; }
    let t;
    $('quest-search').addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => loadBoard(), 350); });
    $('quest-all').onchange = $('quest-closed').onchange = () => loadBoard();
    $('quest-refresh').onclick = () => { Q.details = {}; loadBoard(true); };
    $('forge-refresh').onclick = () => forge().catch(e => toast(e.message));
    $('forge-md').addEventListener('input', () => { Q.forgeDirty = true; });
    $('forge-close').onclick = () => { $('forge-editor').hidden = true; Q.forgePath = ''; };
    $('forge-save').onclick = () => saveDraft().catch(e => toast(e.message));
    $('forge-submit').onclick = async () => {
      try {
        if (Q.forgeDirty) await saveDraft();
        await fx().typeInTerminal('h1 report submit ' + shq(Q.forgePath),
          'Submission typed into the Shadow Console. Press Enter: h1 shows the report and only sends it if you type submit.');
      } catch (e) { toast(e.message); }
    };
    $('forge-weak-load').onclick = async () => {
      const q = fx().currentEngagement()?.quest; if (!q) return;
      $('forge-weak-load').disabled = true;
      try {
        const w = await api('/api/quests/' + encodeURIComponent(q.handle) + '/weaknesses');
        $('forge-weak').replaceChildren(el('option', '', 'No weakness selected'), ...w.weaknesses.map(x => { const o = el('option', '', `${x.external_id || ''} ${x.name}`.trim()); o.value = x.id; return o; }));
        $('forge-weak').firstChild.value = '';
      } catch (e) { toast(e.message); } finally { $('forge-weak-load').disabled = false; }
    };
    $('forge-ai').onclick = async () => {
      const eng = fx().currentEngagement(); if (!eng?.quest) return;
      const btn = $('forge-ai'); btn.disabled = true; $('forge-ai-status').textContent = 'The Fox is drafting from your notes and the checked evidence…';
      try {
        const job_ids = [...document.querySelectorAll('input[name="forge-job"]:checked')].map(c => c.value).slice(0, 4);
        const r = await api('/api/quests/' + encodeURIComponent(eng.quest.handle) + '/draft', 'POST', {
          engagement_id: eng.id, title: $('forge-title-in').value, asset: $('forge-asset').value, severity: $('forge-sev').value,
          notes: $('forge-notes').value, job_ids});
        for (const k of ['summary', 'steps', 'supporting', 'impact']) $('forge-' + k).value = r.fields[k];
        $('forge-ai-status').textContent = `Drafted by ${r.model || 'your model'}. Check every line against your evidence before saving.`;
      } catch (e) { $('forge-ai-status').textContent = ''; toast(e.message); } finally { btn.disabled = false; }
    };
    $('forge-form').onsubmit = async e => {
      e.preventDefault();
      const eng = fx().currentEngagement(); if (!eng?.quest) return;
      try {
        const r = await api('/api/quests/' + encodeURIComponent(eng.quest.handle) + '/reports', 'POST', {
          title: $('forge-title-in').value, asset: $('forge-asset').value, severity: $('forge-sev').value, weakness_id: $('forge-weak').value,
          summary: $('forge-summary').value, steps: $('forge-steps').value, supporting: $('forge-supporting').value, impact: $('forge-impact').value});
        toast(r.scope_matched ? 'Draft saved and linked to the program asset.' : 'Draft saved. Pick an asset from the scope so HackerOne links it.');
        await forge();
        await openDraft(r.path);
      } catch (err) { toast(err.message); }
    };
    document.addEventListener('foxworx:view', e => {
      if (e.detail === 'quests' && !Q.board) loadBoard();
      if (e.detail === 'evidence') forge().catch(err => toast(err.message));
      if (e.detail === 'camp') camp().catch(() => {});
    });
    setInterval(lock, 1200);
    setInterval(() => { if (!document.hidden && !$('workbench').hidden) camp().catch(() => {}); }, 60000);
    const start = setInterval(() => {
      if ($('workbench').hidden || !fx().currentEngagement()) return;
      clearInterval(start);
      lock();
      camp().catch(() => {});
      if (!$('view-quests').hidden) loadBoard();
      if (!$('view-evidence').hidden) forge().catch(() => {});
    }, 300);
  }

  // ------------------------------------------------------------------ Camp card
  async function camp() {
    if (!Q.board) { try { Q.board = await api('/api/quests'); renderBoard(); } catch { return; } }
    const reports = await api('/api/quest-reports').catch(() => ({reports: []}));
    const accepted = Object.keys(Q.board.accepted || {});
    $('camp-q-accepted').textContent = String(accepted.length);
    $('camp-q-drafts').textContent = String(reports.reports.filter(r => r.status !== 'submitted').length);
    $('camp-q-submitted').textContent = String(reports.reports.filter(r => r.status === 'submitted').length);
    $('camp-q-open').textContent = String(Q.board.stats?.open_bounty ?? '–');
    const picks = Q.board.programs.filter(p => !Q.board.accepted?.[p.handle]).slice(0, 3);
    $('camp-q-fresh').replaceChildren(el('small', 'muted', 'Top quests not yet accepted'), ...picks.map(p => {
      const b = el('button', 'camp-battle'); b.type = 'button';
      b.append(el('span', 'camp-battle-ic gold', '📜'), el('span', 'camp-battle-tool', p.name || p.handle),
               el('span', 'camp-battle-word ' + (p.automation === 'restricted' ? 'warn' : 'good'), p.automation === 'restricted' ? '🔒 scheme' : (p.score ?? 0).toFixed(1)),
               el('span', 'muted small', money(p.pay_median) || ''));
      b.onclick = () => selectQuest(p.handle).catch(e => toast(e.message));
      return b;
    }));
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire); else wire();
})();
