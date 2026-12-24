import test from 'node:test';
import assert from 'node:assert/strict';
import {readCookie,human,filterRows,riskClass,dateTime,api,ApiError} from '../src/api.js';
test('cookie parser handles encoded value and exact name',()=>{assert.equal(readCookie('sentinel_csrf','other=1; sentinel_csrf=abc%2Bdef; a=b'),'abc+def');assert.equal(readCookie('x','xy=1'),'')});
test('record search and status labels',()=>{assert.equal(filterRows([{name:'Ravi'},{name:'Meera'}],'RAV').length,1);assert.equal(human('in_progress'),'In Progress')});
test('risk class boundaries',()=>{assert.equal(riskClass(80),'critical');assert.equal(riskClass(60),'high');assert.equal(riskClass(30),'medium');assert.equal(riskClass(29),'low')});
test('UTC date formatting',()=>assert.match(dateTime('2026-12-24T10:00:00Z'),/UTC/));
test('API propagates validation errors',async()=>{const old=globalThis.fetch;globalThis.fetch=async()=>({ok:false,status:422,json:async()=>({detail:[{loc:['body','name'],msg:'Required'}]})});try{await assert.rejects(api('/assets'),e=>e instanceof ApiError&&e.status===422&&e.message==='name: Required')}finally{globalThis.fetch=old}});
