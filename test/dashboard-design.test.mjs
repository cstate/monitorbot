import test from 'node:test';
import assert from 'node:assert/strict';
import {orderRecords,metricObservation,formatAge} from '../dashboard/form-tools.mjs';

test('dashboard ages stay readable across seconds, minutes, hours and days',()=>{
 const now=Date.parse('2026-11-01T12:00:00Z');
 assert.equal(formatAge(now-1000,now),'just now');
 assert.equal(formatAge(now-59000,now),'59s ago');
 assert.equal(formatAge(now-60000,now),'1m ago');
 assert.equal(formatAge(now-65573000,now),'18h ago');
 assert.equal(formatAge(new Date(now-172800000).toISOString(),now),'2d ago');
 assert.equal(formatAge('invalid',now),'Unknown');
});

test('active incidents precede newer completed operational records and remain filterable',()=>{
 const rows=[{title:'Research',recordType:'research-note',state:'completed',updatedAt:'2026-10-30'},
  {title:'API failure',recordType:'incident',state:'active',severity:'down',updatedAt:'2026-10-01'},
  {title:'Experiment',recordType:'experiment',state:'active',updatedAt:'2026-10-29'}];
 assert.deepEqual(orderRecords(rows).map(r=>r.title),['API failure','Experiment','Research']);
 assert.equal(rows[0].title,'Research','sorting must not mutate the source');
 assert.deepEqual(orderRecords(rows,{query:'API',filter:'active-incidents'}).map(r=>r.title),['API failure']);
 assert.equal(orderRecords(rows,{filter:'completed'}).length,1);
});
test('typed metric entry retains history, public selection, zero and explicit missing observations',()=>{
 const f=Object.fromEntries(Object.entries({id:'latency',title:'Latency',unit:'ms',value:'0',at:'2026-10-30T12:00'}).map(([k,value])=>[k,{value}]));f.missing={checked:false};
 const previous={public:true,points:[{at:'2026-10-29T12:00:00Z',value:4}]};
 const result=metricObservation(f,previous);assert.equal(result.public,true);assert.equal(result.points.length,2);assert.equal(result.points[1].value,0);assert.equal(previous.points.length,1);
 f.value.value='';assert.throws(()=>metricObservation(f),/numeric value/);f.missing.checked=true;assert.equal(metricObservation(f).points[0].value,null);
});
