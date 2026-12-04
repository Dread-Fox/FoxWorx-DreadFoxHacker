"""Contract debrief: every hunt's leads and the operator's own jobs, combined per host, ranked, with evidence."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from foxworx.debrief import Debrief
from foxworx.models import ChatSpec
from tests.test_fox_quest_actions import calls_once, copilot  # noqa: F401  (fixture)

OWNER = 'local-operator'
INC, EXC = ['*.acme.test'], ['pay.acme.test']


def lead(i, kind, value, label, host, step, tool):
    return {'id': f'F{i}', 'kind': kind, 'value': value, 'label': label, 'host': host, 'step': step, 'tool': tool,
            'branch': 'main', 'seen_by': [step], 'led_to': []}


@pytest.fixture
def contract(store, cfg):
    eng = store.put('engagement', OWNER, {'name': 'Acme', 'include': INC, 'exclude': EXC, 'notes': ''})
    hunt_job = store.put('job', OWNER, {'engagement_id': eng['id'], 'tool': 'dig', 'status': 'succeeded'})
    store.put('rabbit', OWNER, {'engagement_id': eng['id'], 'objective': 'Look for dangling DNS', 'target': '*', 'status': 'blocked',
                                'summary': 'mail.acme.test points at a mail vendor', 'next_steps': 'Check the vendor account',
                                'leads_version': 1, 'created': '2026-12-04T10:00:00+00:00',
                                'steps': [{'number': 1, 'profile': 'advanced', 'tool': 'dig', 'status': 'succeeded', 'job_id': hunt_job['id']}],
                                'findings': [lead(1, 'dns-record', 'mail.acme.test CNAME vendor.example.net', 'mail.acme.test CNAME vendor.example.net', 'mail.acme.test', 1, 'dig'),
                                             lead(2, 'dns-status', 'old.acme.test NXDOMAIN', 'old.acme.test CNAME → NXDOMAIN', 'old.acme.test', 1, 'dig'),
                                             lead(3, 'dns-record', 'www.acme.test CNAME edge.acme.test', 'www.acme.test CNAME edge.acme.test', 'www.acme.test', 1, 'dig')]})
    manual = store.put('job', OWNER, {'engagement_id': eng['id'], 'tool': 'httpx', 'status': 'succeeded', 'returncode': 0,
                                      'argv': ['/usr/bin/httpx', '-u', 'https://mail.acme.test']})
    folder = cfg.state / 'jobs' / manual['id']; folder.mkdir(parents=True, exist_ok=True)
    (folder / 'combined.log').write_text('https://mail.acme.test/admin [401] [Admin]\nmail.acme.test:8443\nhttps://pay.acme.test [200]\n')
    return eng, hunt_job, manual


def debrief(store, cfg):
    return Debrief(store, SimpleNamespace(backfill=lambda owner, run: run), cfg.state / 'jobs')


def test_debrief_combines_hunts_and_manual_jobs_per_host(store, cfg, contract):
    eng, hunt_job, manual = contract
    d = debrief(store, cfg).get(OWNER, eng['id'])
    assert d['totals']['hunts'] == 1 and d['totals']['jobs'] == 2 and d['totals']['tools'] == 2
    mail = next(h for h in d['hosts'] if h['host'] == 'mail.acme.test')
    assert mail['tools'] == ['dig', 'httpx'] and 'port 8443 open on mail.acme.test' in mail['ports']
    assert any('/admin' in e for e in mail['endpoints']) and d['hosts'][0]['host'] in ('old.acme.test', 'mail.acme.test')
    assert not any(h['host'] == 'pay.acme.test' for h in d['hosts'])           # excluded host never becomes a lead
    titles = [h['title'] for h in d['highlights']]
    assert titles[0].startswith('Name does not resolve: old.acme.test')
    assert 'CNAME to an outside service: vendor.example.net' in titles
    assert not any('edge.acme.test' in t for t in titles)                        # an in-scope CNAME is not "outside"
    assert any(t.startswith('Interesting endpoint') for t in titles) and any(t.startswith('Uncommon open port') for t in titles)
    cname = next(h for h in d['highlights'] if 'vendor.example.net' in h['title'])
    assert cname['evidence'][0] == {'run_id': cname['evidence'][0]['run_id'], 'hunt': 'Look for dangling DNS', 'step': 1,
                                    'job_id': hunt_job['id'], 'tool': 'dig', 'lead_id': 'F1'}
    port = next(h for h in d['highlights'] if h['title'].startswith('Uncommon'))
    assert port['evidence'][0]['job_id'] == manual['id'] and port['evidence'][0]['manual']
    assert d['hunts'][0]['summary'].startswith('mail.acme.test points') and d['hunts'][0]['leads'] == 3


def test_debrief_is_owner_scoped(store, cfg, contract):
    with pytest.raises(HTTPException) as e:
        debrief(store, cfg).get('someone-else', contract[0]['id'])
    assert e.value.status_code == 404


async def test_the_fox_answers_from_the_debrief(copilot, store, cfg, contract):  # noqa: F811
    eng = contract[0]
    copilot.debrief = debrief(store, cfg)
    seen = []
    copilot.gateway = calls_once('find_quests', {'query': 'x'}, seen)
    await copilot.chat(OWNER, ChatSpec(engagement_id=eng['id'], message='what did we find overall?'))
    raw = seen[0]['messages'][1]['content']
    assert 'contract_debrief' in raw and 'old.acme.test' in raw and 'Check the vendor account' in raw
    assert 'contract_debrief' in seen[0]['messages'][0]['content']               # the Fox is told how to use it


def test_combined_evidence_and_noise_filters(store, cfg):
    eng = store.put('engagement', OWNER, {'name': 'Acme', 'include': INC, 'exclude': [], 'notes': ''})
    ok = store.put('job', OWNER, {'engagement_id': eng['id'], 'tool': 'dig', 'status': 'succeeded', 'argv': ['/usr/bin/dig', 'mail.acme.test']})
    bad = store.put('job', OWNER, {'engagement_id': eng['id'], 'tool': 'curl', 'status': 'failed', 'argv': ['/usr/bin/curl', 'https://mail.acme.test']})
    store.put('rabbit', OWNER, {'engagement_id': eng['id'], 'objective': 'DNS', 'target': '*', 'status': 'blocked', 'leads_version': 1,
                                'steps': [{'number': 1, 'tool': 'dig', 'status': 'succeeded', 'job_id': ok['id']},
                                          {'number': 2, 'tool': 'curl', 'status': 'failed', 'job_id': bad['id'], 'result': 'failed (exit 35): TLS alert'}],
                                'findings': [lead(1, 'dns-record', 'mail.acme.test CNAME vendor.example.net', 'mail.acme.test CNAME vendor.example.net', 'mail.acme.test', 1, 'dig'),
                                             lead(2, 'url', 'https://cdn.acme.test/console/app.js', 'https://cdn.acme.test/console/app.js', 'cdn.acme.test', 1, 'dig'),
                                             lead(3, 'url', 'https://www.acme.test', 'https://www.acme.test [403] [] [Attention Required! | Cloudflare]', 'www.acme.test', 1, 'dig')]})
    d = debrief(store, cfg).get(OWNER, eng['id'])
    (top,) = d['highlights']                                     # static asset and bot challenge are not flagged
    assert top['title'] == 'Possible dangling record: mail.acme.test → vendor.example.net' and top['score'] == 5
    assert 'TLS alert' in top['why'] and {e['job_id'] for e in top['evidence']} == {ok['id'], bad['id']}
    assert next(h for h in d['hosts'] if h['host'] == 'mail.acme.test')['failed'] == ['#2 curl: failed (exit 35): TLS alert']
