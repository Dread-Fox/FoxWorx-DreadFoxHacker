"""Contract debrief: everything every tool found on one contract, combined.

Joins the leads of every Hunt on the contract with leads parsed from the operator's own (manual) jobs, groups them
by host, and ranks the things worth a closer look with plain rules (third-party CNAMEs, names that do not resolve,
template matches, interesting paths, unusual ports, auth walls and server errors). Every item keeps its evidence:
which hunt, step, tool and job produced it. Nothing here is a verified vulnerability.
"""
from __future__ import annotations

import re
from functools import lru_cache

from fastapi import HTTPException

from . import leads
from .ai import redact
from .scope import allowed
from .store import now

MAX_RUNS = 70
MAX_JOBS = 200
INTERESTING = re.compile(r'(admin|login|signin|sign-in|sso|oauth|debug|\.git|\.env|swagger|api-docs|openapi|graphql|actuator|'
                         r'phpinfo|backup|\.bak|config|console|internal|staging|dev\b|test\b|upload|metrics|server-status)', re.I)
COMMON_PORTS = {'80', '443'}
STATIC = re.compile(r'\.(?:js|mjs|css|map|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|ico|webp|avif|mp4|webm)(?:[?#]|$)', re.I)
ADMIN_HOST = re.compile(r'^(?:admin|console|dashboard|internal|staging|dev|test|debug|jenkins|grafana|kibana)[.-]', re.I)


@lru_cache(maxsize=512)
def _manual_leads(path: str, size: int, mtime: int, tool: str, args: tuple, include: tuple, exclude: tuple) -> tuple:
    """Leads from one finished manual job's log (cached until the file changes)."""
    with open(path, 'rb') as f:
        head = f.read(262144).decode('utf-8', 'replace')
    found, _ = leads.extract(tool, redact(head), list(args), list(include), list(exclude))
    return tuple(tuple(sorted(x.items())) for x in found)


def _flags(lead: dict, include, exclude) -> list[tuple[int, str, str]]:
    """(score, title, why) for one lead; higher means look at it sooner."""
    kind, value, label = lead['kind'], lead['value'], lead['label']
    out = []
    if kind == 'dns-record':
        parts = value.split()
        if len(parts) == 3 and parts[1] == 'CNAME':
            target = parts[2].rstrip('.').lower()
            if not allowed(target, include, exclude):
                out.append((3, f'CNAME to an outside service: {target}',
                            'If that service account or resource was released, the name may be claimable (subdomain takeover). '
                            'Check whether the target still serves this name.'))
    elif kind == 'dns-status':
        out.append((4, f'Name does not resolve: {label}',
                    'A record that points nowhere can be a dangling DNS entry. Check its CNAME chain and the owning service.'))
    elif kind == 'template-match':
        sev = re.search(r'\[(info|low|medium|high|critical|unknown)', label)
        rank = {'critical': 6, 'high': 5, 'medium': 4, 'low': 3}.get(sev[1] if sev else '', 2)
        out.append((rank, f'Template match: {label}', 'A scanner template matched. Confirm it by hand before treating it as real.'))
    elif kind in ('path', 'url'):
        target = value.split('://', 1)[-1]
        path = '/' + target.split('/', 1)[1] if '/' in target else '/'
        if STATIC.search(path):
            return out                                  # scripts, styles, fonts and images are not endpoints to test
        if INTERESTING.search(path):
            out.append((3, f'Interesting endpoint: {label}', 'Admin, login, debug, config or API documentation surfaces deserve a manual look.'))
        if ADMIN_HOST.match(lead.get('host', '')) and path in ('/', ''):
            out.append((2, f'Console or admin-style host: {label}', 'The host name suggests an operator or developer surface; see what it serves.'))
        status = re.search(r'\[(\d{3})\]|HTTP (\d{3})', label)
        code = (status[1] or status[2]) if status else ''
        if code in ('401', '403') and re.search(r'Attention Required|Just a moment|Bot Management|captcha', label, re.I):
            pass                                        # a CDN bot challenge, not the application's own access control
        elif code in ('401', '403'):
            out.append((2, f'Auth wall ({code}): {label}', 'Something is protected here; check what it is and how it authenticates.'))
        elif code.startswith('5'):
            out.append((2, f'Server error ({code}): {label}', 'Errors can leak stack traces or reveal fragile handling.'))
    elif kind == 'open-port':
        port = re.search(r':(\d+)', value)
        if port and port[1] not in COMMON_PORTS:
            out.append((2, f'Uncommon open port: {label}', 'Services off 80/443 are often less hardened. Fingerprint it.'))
    elif kind == 'http-status':
        code = value.rsplit(' ', 1)[-1]
        if code.startswith('5'):
            out.append((2, f'Server error: {label}', 'Errors can leak stack traces or reveal fragile handling.'))
    return out


class Debrief:
    def __init__(self, store, rabbit, jobs_dir):
        self.store, self.rabbit, self.jobs_dir = store, rabbit, jobs_dir

    def get(self, owner: str, engagement_id: str) -> dict:
        eng = self.store.get('engagement', engagement_id, owner)
        if not eng:
            raise HTTPException(404, 'Engagement not found')
        include, exclude = eng.get('include', []), eng.get('exclude', [])
        runs = [self.rabbit.backfill(owner, r) for r in self.store.list('rabbit', owner, MAX_RUNS, engagement_id=engagement_id)]
        jobs = self.store.list('job', owner, MAX_JOBS, engagement_id=engagement_id)
        jobs_by_id = {j['id']: j for j in jobs}
        merged: dict[tuple, dict] = {}
        tools, hunt_jobs = set(), set()

        def add(lead: dict, source: dict):
            key = (lead['kind'], lead['value'].lower())
            item = merged.get(key)
            if item is None:
                item = merged[key] = {'kind': lead['kind'], 'value': lead['value'], 'label': lead['label'],
                                      'host': lead.get('host', ''), 'sources': []}
            if len(item['sources']) < 8 and source not in item['sources']:
                item['sources'].append(source)
            if source.get('tool'):
                tools.add(source['tool'])

        failures: dict[str, list] = {}
        for run in runs:
            step_job = {s.get('number'): s.get('job_id') for s in run.get('steps', [])}
            hunt_jobs.update(j for j in step_job.values() if j)
            for st in run.get('steps', []):
                job = jobs_by_id.get(st.get('job_id') or '')
                if job and st.get('status') in ('failed', 'timed_out'):
                    for h in leads.arg_hosts((job.get('argv') or [''])[1:], include, exclude):
                        failures.setdefault(h, []).append({'run_id': run['id'], 'hunt': run.get('objective', '')[:80], 'step': st.get('number'),
                                                           'job_id': job['id'], 'tool': st.get('tool') or job.get('tool', ''),
                                                           'result': (st.get('result') or st.get('status', ''))[:160]})
            for f in run.get('findings', []):
                for number in (f.get('seen_by') or [])[:4]:
                    add(f, {'run_id': run['id'], 'hunt': run.get('objective', '')[:80], 'step': number,
                            'job_id': step_job.get(number), 'tool': f.get('tool', ''), 'lead_id': f['id']})
        for job in jobs:
            if job['id'] in hunt_jobs or job.get('status') != 'succeeded':
                continue
            path = self.jobs_dir / job['id'] / 'combined.log'
            if not path.is_file() or path.is_symlink():
                continue
            try:
                st = path.stat()
                found = [dict(x) for x in _manual_leads(str(path), st.st_size, st.st_mtime_ns, job.get('tool', ''),
                                                        tuple((job.get('argv') or [''])[1:]), tuple(include), tuple(exclude))]
            except OSError:
                continue
            for f in found:
                add(f, {'job_id': job['id'], 'tool': job.get('tool', ''), 'manual': True})

        hosts: dict[str, dict] = {}
        highlights = []
        grouped: dict[tuple, dict] = {}
        for item in merged.values():
            h = item['host'] or '(no host)'
            entry = hosts.setdefault(h, {'host': h, 'leads': 0, 'ports': [], 'http': [], 'dns': [], 'endpoints': [],
                                         'other': [], 'failed': [], 'tools': set(), 'hunts': set(), 'score': 0})
            entry['leads'] += 1
            entry['tools'].update(s['tool'] for s in item['sources'] if s.get('tool'))
            entry['hunts'].update(s['run_id'] for s in item['sources'] if s.get('run_id'))
            bucket = {'open-port': 'ports', 'http-status': 'http', 'dns-record': 'dns', 'dns-status': 'dns',
                      'url': 'endpoints', 'path': 'endpoints'}.get(item['kind'], 'other')
            if len(entry[bucket]) < 25:
                entry[bucket].append(item['label'])
            for score, title, why in _flags(item, include, exclude):
                # One highlight per host and kind of signal: the first example, a count, and evidence from each source.
                category = title.split(':', 1)[0]
                key = (h, category)
                group = grouped.get(key)
                if group is None:
                    group = grouped[key] = {'host': h, 'category': category, 'title': title[:200], 'why': why, 'score': score,
                                            'evidence': [], 'count': 0, 'lead_kinds': set()}
                group['count'] += 1
                group['score'] = max(group['score'], score)
                group['lead_kinds'].add(item['kind'])
                for e in item['sources']:
                    if len(group['evidence']) < 6 and e not in group['evidence']:
                        group['evidence'].append(e)
        # Evidence from different tools that means more together: a CNAME to an outside service plus a name that does not
        # resolve, or plus requests to it that fail, is the classic dangling-record pattern.
        for (h, category), group in list(grouped.items()):
            if category != 'CNAME to an outside service':
                continue
            dead = grouped.get((h, 'Name does not resolve'))
            failed = failures.get(h, [])
            if dead or failed:
                target = group['title'].split(': ', 1)[1]
                parts = (['the name does not resolve'] if dead else []) + ([f'{len(failed)} request{"s" if len(failed) != 1 else ""} to it failed '
                         f'({failed[0]["tool"]}: {failed[0]["result"][:90]})'] if failed else [])
                del grouped[(h, category)]              # the combined item carries the CNAME evidence
                grouped[(h, 'combined')] = {'host': h, 'category': 'combined', 'score': 5, 'count': 1, 'lead_kinds': {'combined'},
                    'title': f'Possible dangling record: {h} → {target}',
                    'why': f'Combined evidence: {h} is a CNAME to {target}, and ' + ' and '.join(parts) + '. Check whether the '
                           f'{target} resource or account still exists and is owned by the program (subdomain takeover check).',
                    'evidence': (group['evidence'][:3] + (dead['evidence'][:2] if dead else []) + failed[:3])[:6]}
        for g in grouped.values():
            if g['count'] > 1:
                g['title'] = f"{g['title']} (+{g['count'] - 1} more like it on this host)"
            hosts[g['host']]['score'] = max(hosts[g['host']]['score'], g['score'])
            highlights.append({k: g[k] for k in ('host', 'title', 'why', 'score', 'evidence', 'count')})
        for h, fails in failures.items():
            if h in hosts:
                hosts[h]['failed'] = [f"#{f['step']} {f['tool']}: {f['result']}" for f in fails[:10]]
        # A host seen by several tools or hunts is better understood, and joined evidence is worth showing.
        for entry in hosts.values():
            entry['tools'] = sorted(entry['tools'])
            entry['hunts'] = len(entry['hunts'])
        highlights.sort(key=lambda x: (-x['score'], x['host']))
        host_list = sorted(hosts.values(), key=lambda e: (-e['score'], -e['leads'], e['host']))
        conclusions = [{'run_id': r['id'], 'objective': r.get('objective', ''), 'status': r.get('status', ''),
                        'created': r.get('created', ''), 'summary': r.get('summary', ''), 'next_steps': r.get('next_steps', ''),
                        'leads': len(r.get('findings', [])), 'steps': len(r.get('steps', []))} for r in runs]
        return {'engagement_id': engagement_id, 'generated_at': now(),
                'totals': {'hunts': len(runs), 'jobs': len(jobs), 'tools': len(tools), 'hosts': len(hosts),
                           'leads': len(merged), 'highlights': len(highlights)},
                'highlights': highlights[:60], 'hosts': host_list[:200], 'hunts': conclusions,
                'notice': 'Combined from parsed tool output across every hunt and manual job on this contract. '
                          'Nothing here is verified; confirm by hand before reporting.'}

    def for_model(self, owner: str, engagement_id: str) -> dict:
        """A compact copy for the Fox's chat context."""
        d = self.get(owner, engagement_id)
        return {'totals': d['totals'],
                'worth_a_look': [{k: h[k] for k in ('host', 'title', 'score')} | {'evidence_jobs': [e.get('job_id') for e in h['evidence'] if e.get('job_id')][:3]}
                                 for h in d['highlights'][:25]],
                'hosts': [{'host': h['host'], 'leads': h['leads'], 'ports': h['ports'][:6], 'http': h['http'][:4], 'dns': h['dns'][:6],
                           'endpoints': h['endpoints'][:6], 'tools': h['tools'][:8]} for h in d['hosts'][:40]],
                'hunt_conclusions': [{k: c[k] for k in ('objective', 'status', 'summary', 'next_steps', 'leads')} for c in d['hunts'][:10]],
                'note': d['notice']}
