/* FOXWORX — contract debrief: everything every tool found on the selected contract, combined.
   Read-only viewer over /api/engagements/{id}/debrief. Parsed tool output is never a verified finding. */
const $=id=>document.getElementById(id);
const text=(tag,value='',cls='')=>{const el=document.createElement(tag);el.textContent=value;if(cls)el.className=cls;return el;};
const stars=n=>'★'.repeat(Math.max(1,Math.min(5,n-1)));

export function createDebrief({api,toast,onJob,onHunt,askFox}){
  let eng='',data=null,busy=false;
  function evidence(list){
    const row=text('div','','debrief-evidence');
    for(const e of list||[]){
      const label=e.manual?`${e.tool||'job'} (your job)`:`#${e.step} ${e.tool||''}${e.lead_id?' · '+e.lead_id:''}`;
      const b=text('button',label,'tiny');b.type='button';b.title=e.hunt?`Hunt: ${e.hunt}`:'Manual job';
      if(e.job_id)b.onclick=()=>onJob(e.job_id);else b.disabled=true;
      row.append(b);
    }
    return row;
  }
  function render(){
    const t=data.totals;
    $('debrief-totals').replaceChildren(...[[t.hosts,'hosts'],[t.leads,'leads'],[t.highlights,'worth a look'],[t.tools,'tools'],[t.hunts,'hunts'],[t.jobs,'tool runs']]
      .map(([n,l])=>{const d=text('div','','debrief-stat');d.append(text('strong',String(n)),text('small',l));return d;}));
    const hl=$('debrief-highlights');hl.replaceChildren();
    if(!data.highlights.length)hl.append(text('p','Nothing stands out yet. Run a hunt or a few tools on this contract.','hint'));
    for(const h of data.highlights){
      const item=text('div','',`debrief-item score-${Math.min(h.score,6)}`);
      const head=text('div','','debrief-item-head');head.append(text('span',stars(h.score),'debrief-stars'),text('strong',h.title));
      item.append(head,text('div',h.host,'debrief-host'),text('p',h.why,'hint'),evidence(h.evidence));hl.append(item);
    }
    const hunts=$('debrief-hunts');hunts.replaceChildren();
    if(!data.hunts.length)hunts.append(text('p','No hunts on this contract yet.','hint'));
    for(const r of data.hunts){
      const item=text('div','','debrief-item');
      const when=r.created?new Date(r.created).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'';
      item.append(text('strong',r.objective.slice(0,140)),text('div',`${when} · ${r.status} · ${r.steps} steps · ${r.leads} leads`,'debrief-host'));
      if(r.summary)item.append(text('p','Concluded: '+r.summary));
      if(r.next_steps)item.append(text('p','Next: '+r.next_steps,'hint'));
      const b=text('button','Open this hunt →','tiny');b.type='button';b.onclick=()=>onHunt(r.run_id);item.append(b);hunts.append(item);
    }
    hosts();
    $('debrief-notice').textContent=data.notice;
  }
  function hosts(){
    const q=$('debrief-filter').value.trim().toLowerCase(),box=$('debrief-hosts');box.replaceChildren();
    const list=data.hosts.filter(h=>!q||JSON.stringify(h).toLowerCase().includes(q));
    if(!list.length)box.append(text('p',q?'No host matches that filter.':'No hosts found yet.','hint'));
    for(const h of list.slice(0,150)){
      const d=document.createElement('details');d.className='debrief-hostcard';
      d.append(text('summary',`${h.score>=3?'⭐ ':''}${h.host} · ${h.leads} lead${h.leads===1?'':'s'} · ${h.tools.join(', ')||'—'}${h.hunts>1?` · ${h.hunts} hunts`:''}`));
      for(const [label,key] of [['Open ports','ports'],['HTTP','http'],['DNS','dns'],['Endpoints','endpoints'],['Failed requests','failed'],['Other','other']]){
        if(!(h[key]||[]).length)continue;
        const row=text('div','','debrief-row');row.append(text('span',label,'debrief-label'));
        const ul=document.createElement('ul');for(const v of h[key])ul.append(text('li',v));row.append(ul);d.append(row);
      }
      box.append(d);
    }
  }
  async function refresh(id){
    if(!id||busy)return;eng=id;busy=true;
    $('debrief-updated').textContent='Combining every tool run…';
    try{const r=await api(`/api/engagements/${encodeURIComponent(id)}/debrief`);if(id!==eng)return;data=r;render();$('debrief-updated').textContent='Updated '+new Date().toLocaleTimeString();}
    catch(e){$('debrief-updated').textContent='Debrief unavailable: '+e.message;toast(e.message);}
    finally{busy=false;}
  }
  function setEngagement(id){eng=id;data=null;for(const k of ['debrief-totals','debrief-highlights','debrief-hunts','debrief-hosts'])$(k).replaceChildren();}
  $('debrief-refresh').onclick=()=>refresh(eng);
  $('debrief-filter').addEventListener('input',()=>{if(data)hosts();});
  $('debrief-ask').onclick=()=>askFox();
  return {refresh,setEngagement};
}
