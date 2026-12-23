import {orderRecords,metricObservation} from './form-tools.mjs';
import { monitorFields, monitorValues, populateMonitor } from './monitor-form.mjs';

export function createOperations({ request, node, table, action, show, monitors, can, formTools, openResponse }) {
  const $ = selector => document.querySelector(selector), recordKinds = { incident:'Incident', experiment:'Experiment', 'release-note':'Release note', changelog:'Changelog', roadmap:'Roadmap', 'eval-report':'Eval report', 'agent-run':'Agent run', decision:'Decision', 'research-note':'Research note' };
  let selectedMonitor = null, editingRecord = null, recordKey = null, componentDefinitions = [], subscriberRows = [], metricRows = [], recordRows = [];
  const download = (name, text, type = 'application/json') => { const url = URL.createObjectURL(new Blob([text], {type})), link = node('a',undefined,{href:url,download:name}); link.click(); setTimeout(()=>URL.revokeObjectURL(url),1000); };
  const submit = (selector, handler) => $(selector).addEventListener('submit', async event => { event.preventDefault(); const button = event.target.querySelector('button[type=submit],button:not([type])'); if(button)button.disabled=true;
    try { await handler(event.target.elements); } catch(error) { show(error.message,true,event.target); } finally { if(button)button.disabled=false; } });
  const editForm = $('#edit-monitor'); editForm.innerHTML = $('#add-monitor').innerHTML;
  editForm.elements.id.readOnly = true; editForm.elements.type.disabled = true; editForm.querySelector('button:not([type])').textContent = 'Save monitor';
  for (const form of [$('#add-monitor'),editForm]) form.addEventListener('change',()=>monitorFields(form));
  monitorFields($('#add-monitor')); monitorFields(editForm);
  $('#close-monitor').addEventListener('click',()=>{$('#monitor-inspector').hidden=true;});
  submit('#edit-monitor',async fields=>{await request(`monitors/${selectedMonitor.id}`,{method:'PATCH',body:monitorValues(fields,selectedMonitor)});show('Monitor saved.');await monitors();await openMonitor(selectedMonitor.id);});
  submit('#clone-monitor',async fields=>{const id=fields.id.value;await request(`monitors/${selectedMonitor.id}/clone`,{method:'POST',body:{id,name:fields.name.value}});show('Paused clone created.');$('#clone-monitor').hidden=true;await monitors();await openMonitor(id);});
  $('#export-monitors').addEventListener('click',()=>request('monitors/export').then(data=>download('monitorbot-monitors.json',JSON.stringify(data,null,2))).catch(e=>show(e.message,true)));
  async function loadArchived() {
    if(!can('control')){$('#archived-monitors').hidden=true;return;}
    const data=await request('monitors/export');
    table('#archived-list',['Monitor','Archived',''],data.archived.map(m=>[m.name,new Date(m.archivedAt).toLocaleString(),action('Restore paused',async()=>{await request(`monitors/${m.id}/restore`,{method:'POST',body:{}});show('Monitor restored and paused.');await monitors();await loadArchived();})]));
  }
  async function openMonitor(id) {
    const [history, definition] = await Promise.all([request(`monitors/${id}/metrics`),can('monitors')?request(`monitors/${id}`):Promise.resolve({monitor:{id,name:id}})]);
    selectedMonitor=definition.monitor;$('#monitor-inspector').hidden=false;$('#selected-monitor-name').textContent=selectedMonitor.name;
    const measures=$('#monitor-measures');measures.replaceChildren();
    for(const [name,value]of [['Observed availability',history.availability===null?'No observations':history.availability.toFixed(2)+'%'],['Observed duration',history.observedMs>0&&history.observedMs<1000?'<1 sec':Math.round(history.observedMs/1000)+' sec'],['Samples',history.samples.length]]){
      const group=node('div');group.append(node('dt',name),node('dd',String(value)));measures.append(group);
    }
    const controls=$('#monitor-actions');controls.replaceChildren();$('#monitor-editor').hidden=!can('monitors');
    if(can('monitors')){
      populateMonitor(editForm,selectedMonitor);
      controls.append(action('Edit',()=>{$('#monitor-editor').open=true;editForm.elements.name.focus();}),action('Clone',()=>{
        const form=$('#clone-monitor');form.hidden=false;form.elements.id.value=(id.slice(0,70)+'-copy');form.elements.name.value=selectedMonitor.name+' copy';form.elements.id.focus();
      }),action('Archive',async()=>{await request(`monitors/${id}/archive`,{method:'POST',body:{}});$('#monitor-inspector').hidden=true;show('Monitor archived. History retained.');await monitors();await loadArchived();}));
    }
    table('#monitor-history',['Time','Result','Latency','Details'],history.samples.slice(-30).reverse().map(s=>{
      const details=node('div');if(s.reason)details.append(node('span',s.reason));
      if(s.diagnostics){const disclosure=node('details');disclosure.append(node('summary',`HTTP ${s.diagnostics.statusCode}`),node('pre',JSON.stringify(s.diagnostics,null,2)));details.append(disclosure);}
      return[new Date(s.at).toLocaleString(),s.ok?'Healthy':'Failed',s.latencyMs===null?'—':s.latencyMs+' ms',details];
    }));
    await loadArchived();$('#selected-monitor-name').scrollIntoView({block:'nearest'});
  }

  for(const [value,title]of Object.entries(recordKinds))$('#record-form select[name=recordType]').append(node('option',title,{value}));
  const localDate=value=>{const date=new Date(value);return new Date(date-date.getTimezoneOffset()*60000).toISOString().slice(0,16);};
  function openRecord(record) {
    editingRecord=record||null;recordKey=null;const form=$('#record-form');form.reset();const f=form.elements;
    f.id.value=record?.id||crypto.randomUUID();f.title.value=record?.title||'';f.recordType.value=record?.recordType||'incident';f.state.value=record?.state||'active';
    f.date.value=localDate(record?.date||Date.now());f.date.disabled=!!record;f.recordType.disabled=!!record;
    f.severity.value=record?.severity||(f.recordType.value==='incident'?'notice':'none');f.affected.value=(record?.affected||[]).join('\n');f.kind.value=record?.kind||'';
    for(const key of ['scheduledStart','scheduledEnd'])f[key].value=record?.[key]?localDate(record[key]):'';
    f.summary.value=record?.summary||'';f.body.value=record?.body||'';f.pin.checked=record?.pin||false;
    $('#record-editor-title').textContent=record?'Edit update':'New update';$('#record-preview').hidden=true;$('#record-editor').hidden=false;f.title.focus();
  }
  function recordInput() {
    const f=$('#record-form').elements,record={title:f.title.value,recordType:f.recordType.value,state:f.state.value,severity:f.severity.value,pin:f.pin.checked,
      affected:f.affected.value.split('\n').map(v=>v.trim()).filter(Boolean),summary:f.summary.value,body:f.body.value};
    for(const key of ['scheduledStart','scheduledEnd'])if(f[key].value)record[key]=new Date(f[key].value).toISOString();
    if(f.kind.value)record.kind=f.kind.value;if(!editingRecord){record.id=f.id.value;record.date=new Date(f.date.value).toISOString();}return record;
  }
  $('#record-form').addEventListener('input',()=>{recordKey=null;});
  $('#record-form select[name=recordType]').addEventListener('change',event=>{const f=event.target.form.elements;f.severity.value=event.target.value==='incident'?'notice':'none';f.state.value=['incident','experiment','roadmap'].includes(event.target.value)?'active':'completed';});
  $('#new-record').addEventListener('click',()=>openRecord());$('#cancel-record').addEventListener('click',()=>{$('#record-editor').hidden=true;});
  $('#preview-record').addEventListener('click',async()=>{if(!$('#record-form').reportValidity())return;try{const result=await request('records/preview',{method:'POST',body:{record:recordInput(),...(editingRecord?{id:editingRecord.id}:{})}});$('#record-preview').textContent=result.markdown;$('#record-preview').hidden=false;show('Preview ready.');}catch(error){show(error.message,true);}});
  submit('#record-form',async()=>{
    recordKey ||= crypto.randomUUID();const result=await request(editingRecord?`records/${editingRecord.id}`:'records',{method:editingRecord?'PATCH':'POST',body:recordInput(),revision:editingRecord?.revision,requestId:recordKey});
    if(result.dryRun){$('#record-preview').textContent=JSON.stringify(result.record,null,2);$('#record-preview').hidden=false;show('Dry run complete. Nothing was published.');}
    else{show('Update published.');$('#record-editor').hidden=true;recordKey=null;await loadRecords();}
  });
  async function loadRecords() {
    const data=await request('records');recordRows=data.records;$('#new-record').hidden=!can('write');showRecords();
  }
  function showRecords(){
    table('#record-list',['Update','Type','State','Updated',''],orderRecords(recordRows,{query:$('#record-query').value,filter:$('#record-filter').value}).map(record=>{
      const controls=node('div',undefined,{class:'actions'});if(can('write')){
        controls.append(action('Edit',()=>openRecord(record)));
        if(record.recordType==='incident'&&record.state==='active')controls.append(action('Resolve',async()=>{const result=await request(`incidents/${record.id}/resolve`,{method:'POST',body:{},revision:record.revision});show(result.dryRun?'Dry run complete.':'Incident resolved.');await loadRecords();}));
      }if(record.recordType==='incident')controls.append(action('Response',()=>openResponse(record)));return[record.title,recordKinds[record.recordType],record.state,new Date(record.updatedAt).toLocaleString(),controls];
    }));
  }
  $('#record-query').addEventListener('input',showRecords);$('#record-filter').addEventListener('change',showRecords);
  async function loadComponents() {
    const {systems}=await request('components');componentDefinitions=systems;await formTools.components(systems);$('#component-form').hidden=!can('write');
    table('#component-list',['Component','Category'],systems.map(s=>[s.name,s.category]));$('#component-form').elements.names.value=systems.map(s=>s.name).join('\n');await loadUpstreams();
  }
  const componentInput=()=>$('#component-form').elements.names.value.split('\n').map(s=>s.trim()).filter(Boolean).map(name=>componentDefinitions.find(s=>s.name===name)||{name,category:'Systems'});
  $('#preview-components').addEventListener('click',()=>{$('#component-preview').textContent=JSON.stringify({systems:componentInput()},null,2);$('#component-preview').hidden=false;});
  submit('#component-form',async()=>{const result=await request('components/sync',{method:'POST',body:{systems:componentInput()}});show(result.dryRun?'Component preview ready.':'Component inventory published.');if(!result.dryRun)await loadComponents();});

  async function loadUpstreams(){
    document.querySelector('.upstream-editor').hidden=!can('control');if(!can('control'))return;
    const data=await request('upstreams');$('#upstream-edit').hidden=!can('control');$('#publish-upstreams').hidden=!can('control');
    table('#upstream-list',['Service','Status','Observed','Public page',''],data.components.map(c=>[c.name,Date.now()-Date.parse(c.observedAt)<=c.maxAgeSeconds*1000&&Date.parse(c.observedAt)<=Date.now()+60000?c.status:'unknown',new Date(c.observedAt).toLocaleString(),c.public?'Selected':'Private',can('control')?action(c.public?'Make private':'Select',async()=>{await request('upstreams',{method:'POST',body:{...c,public:!c.public}});await loadUpstreams();}):'']));
    const root=$('#upstream-sources');root.replaceChildren();for(const source of data.sources){const row=node('div',undefined,{class:'schedule-row'});row.append(node('strong',source.name),node('span',source.kind));if(can('control'))row.append(action('Collect',async()=>{await request('upstreams/collect',{method:'POST',body:{id:source.id}});await loadUpstreams();show('Upstream snapshot collected.');}));root.append(row);}
  }
  submit('#upstream-form',async f=>{await request('upstreams',{method:'POST',body:JSON.parse(f.document.value)});await loadUpstreams();show('Upstream snapshot saved privately.');});
  $('#publish-upstreams').addEventListener('click',()=>request('upstreams/publish',{method:'POST',body:{}}).then(r=>show(r.dryRun?'Upstream publication preview ready.':'Selected upstream snapshots published.')).catch(e=>show(e.message,true)));

  let migration=null;
  $('#migration-form').addEventListener('input',()=>{migration=null;$('#apply-migration').disabled=true;});
  $('#migration-form input[name=file]').addEventListener('change',async e=>{const file=e.target.files[0];if(file)$('#migration-form').elements.document.value=await file.text();migration=null;$('#apply-migration').disabled=true;});
  submit('#migration-form',async f=>{const document=JSON.parse(f.document.value),preview=await request('migrations/preview',{method:'POST',body:{document}});migration={document,hash:preview.hash};
    const root=$('#migration-preview');root.replaceChildren();const counts=node('dl',undefined,{class:'measure-list'});for(const [name,value] of Object.entries(preview.counts)){const group=node('div');group.append(node('dt',name),node('dd',String(value)));counts.append(group);}root.append(counts);
    const warnings=node('ul');for(const warning of preview.warnings)warnings.append(node('li',warning));for(const conflict of preview.conflicts)warnings.append(node('li',`${conflict.id}: ${conflict.reason}`));root.append(warnings);$('#apply-migration').disabled=!preview.canApply;show(preview.canApply?'Migration preview ready. No data changed.':'Resolve migration conflicts before applying.',!preview.canApply);
  });
  $('#apply-migration').addEventListener('click',async()=>{try{if(!migration)return;const result=await request('migrations/apply',{method:'POST',body:{document:migration.document,expectedHash:migration.hash}});$('#apply-migration').disabled=true;show(`Imported ${result.imported.records.length} records. No notifications sent; monitors remain paused.`);await monitors();}catch(error){show(error.message,true);}});
  $('#export-migration').addEventListener('click',()=>request('migrations/export').then(data=>download('cstate-private-backup.json',JSON.stringify(data,null,2))).catch(e=>show(e.message,true)));

  function showSubscribers(q='') {
    const selected=subscriberRows.filter(s=>(s.email||s.phone||s.targetId||'').toLowerCase().includes(q.toLowerCase()));
    table('#subscriber-list',['Destination','Channel','State',''],selected.map(s=>[s.email||s.phone||s.targetId||s.id,s.channel,s.status,
      s.status==='active'?action('Unsubscribe',async()=>{await request(`subscribers/${s.id}`,{method:'PATCH',body:{status:'unsubscribed'}});await loadSubscribers();}):s.status==='pending'?(()=>{const form=node('form'),label=node('label',undefined,{class:'check'}),consent=node('input',undefined,{type:'checkbox',required:''}),button=node('button','Activate',{type:'submit'});label.append(consent,node('span','Consent confirmed'));form.append(label,button);form.addEventListener('submit',async e=>{e.preventDefault();try{await request(`subscribers/${s.id}`,{method:'PATCH',body:{status:'active',consent:consent.checked}});await loadSubscribers();}catch(error){show(error.message,true);}});return form;})():node('span','—')]));
  }
  async function loadSubscribers(){const data=await request('subscribers');subscriberRows=data.subscribers;showSubscribers($('#subscriber-search').elements.query.value);}
  submit('#subscriber-search',async f=>showSubscribers(f.query.value));
  $('#export-subscribers').addEventListener('click',()=>request('subscribers/export').then(data=>download('subscribers.csv',data.csv,'text/csv')).catch(e=>show(e.message,true)));
  $('#subscriber-import input[name=file]').addEventListener('change',async event=>{const file=event.target.files[0];if(file)$('#subscriber-import').elements.csv.value=await file.text();});
  submit('#subscriber-import',async f=>{const text=f.csv.value.trim(),body=text.startsWith('[')?{subscribers:JSON.parse(text)}:text.startsWith('{')?JSON.parse(text):{csv:text};const result=await request('subscribers/import',{method:'POST',body});show(`Imported ${result.added} subscribers. No messages sent.`);await loadSubscribers();});
  submit('#managed-subscriber',async f=>{const channel=f.channel.value,destination=f.destination.value;await request('subscribers',{method:'POST',body:{channel,...(channel==='email'?{email:destination}:channel==='sms'?{phone:destination}:{targetId:destination}),consent:f.consent.checked,preferences:{components:[...f.components.selectedOptions].map(o=>o.value)}}});show('Subscriber added.');await loadSubscribers();});

  async function loadMetrics(){
    const data=await request('metrics');metricRows=data.series;const choice=$('#metric-choice'),previous=choice.value;choice.replaceChildren(node('option','New metric',{value:''}));for(const m of metricRows)choice.append(node('option',m.title,{value:m.id}));choice.value=previous;$('#publish-metrics').hidden=!can('control');$('#metric-ingest').closest('details').hidden=!can('control');$('#metric-point').hidden=!can('control');$('#monitor-metric').closest('details').hidden=!can('control');
    table('#metric-list',['Metric','Unit','Samples','Public page',''],data.series.map(s=>[s.title,s.unit,s.points.length,s.public?'Selected':'Private',can('control')?action(s.public?'Make private':'Select',async()=>{await request('metrics',{method:'POST',body:{...s,public:!s.public}});await loadMetrics();}):node('span','—')]));
    const target=$('#metric-collectors');target.replaceChildren();for(const source of data.collectors||[]){const row=node('div',undefined,{class:'schedule-row'});row.append(node('strong',source.title||source.id),node('span',source.kind));if(can('control'))row.append(action('Collect',async()=>{await request('metrics/collect',{method:'POST',body:{id:source.id}});show('Metric samples collected.');await loadMetrics();}));target.append(row);}
  }
  $('#metric-choice').addEventListener('change',()=>{const m=metricRows.find(m=>m.id===$('#metric-choice').value),f=$('#metric-point').elements;f.id.value=m?.id||'';f.title.value=m?.title||'';f.unit.value=m?.unit||'';f.id.readOnly=!!m;});
  submit('#metric-point',async f=>{const previous=metricRows.find(m=>m.id===f.id.value);await request('metrics',{method:'POST',body:metricObservation(f,previous)});await loadMetrics();show('Observation saved.');});
  submit('#upstream-snapshot',async f=>{await request('upstreams',{method:'POST',body:{id:f.id.value,name:f.name.value,url:f.url.value,source:f.source.value,status:f.status.value,observedAt:new Date(f.observedAt.value).toISOString(),maxAgeSeconds:Number(f.freshMinutes.value)*60,public:false}});await loadUpstreams();show('Private snapshot saved.');});
  submit('#metric-ingest',async f=>{await request('metrics',{method:'POST',body:JSON.parse(f.document.value)});show('Metric data saved privately.');await loadMetrics();});
  submit('#monitor-metric',async f=>{await request('metrics/from-monitors',{method:'POST',body:{series:[{id:f.id.value,monitorId:f.monitorId.value,kind:f.kind.value,title:f.title.value,public:f.public.checked}]}});show('Monitor metric prepared.');await loadMetrics();});
  $('#publish-metrics').addEventListener('click',async()=>{try{const data=await request('metrics/publish',{method:'POST',body:{}});show(data.dryRun?'Metric publication preview ready.':'Selected metrics published.');}catch(error){show(error.message,true);}});
  return {openMonitor,loadArchived,loadRecords,loadComponents,loadSubscribers,loadMetrics,monitorValues,
    refreshMonitor:async()=>{if(selectedMonitor&&!$('#monitor-inspector').hidden)await openMonitor(selectedMonitor.id);}};
}
